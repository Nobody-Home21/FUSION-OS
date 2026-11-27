using System;
using System.Runtime.InteropServices;

[StructLayout(LayoutKind.Sequential)]
internal unsafe struct Ipv6AddressStorage
{
    internal fixed byte Bytes[16];
}

[StructLayout(LayoutKind.Sequential)]
internal unsafe struct Ipv6PacketStorage
{
    internal fixed byte Bytes[2048];
}

[StructLayout(LayoutKind.Sequential)]
internal unsafe struct Ipv6NeighborEntry
{
    internal byte Used;
    internal byte State;
    internal ushort Reserved;
    internal ulong LastUsedTick;
    internal fixed byte Address[16];
    internal fixed byte Mac[6];
    internal fixed byte Padding[2];
}

internal static unsafe class Ipv6NetworkStack
{
    private const ushort EtherTypeIpv6 = 0x86DD;
    private const int EthernetHeaderLength = 14;
    private const int Ipv6HeaderLength = 40;
    private const byte NextHeaderHopByHop = 0;
    private const byte NextHeaderTcp = 6;
    private const byte NextHeaderUdp = 17;
    private const byte NextHeaderRouting = 43;
    private const byte NextHeaderFragment = 44;
    private const byte NextHeaderIcmpV6 = 58;
    private const byte NextHeaderDestination = 60;
    private const byte IcmpV6RouterSolicitation = 133;
    private const byte IcmpV6RouterAdvertisement = 134;
    private const byte IcmpV6NeighborSolicitation = 135;
    private const byte IcmpV6NeighborAdvertisement = 136;
    private const byte IcmpV6EchoRequest = 128;
    private const byte IcmpV6EchoReply = 129;
    private const int MaximumNeighbors = 32;

    private static Ipv6AddressStorage s_linkLocalStorage;
    private static Ipv6AddressStorage s_globalStorage;
    private static Ipv6AddressStorage s_gatewayStorage;
    private static Ipv6AddressStorage s_dnsStorage;
    private static Ipv6PacketStorage s_transmitStorage;
    private static Ipv6NeighborEntry* s_neighbors;
    private static byte s_globalPrefixLength;
    private static bool s_initialized;
    private static bool s_globalConfigured;
    private static bool s_routerAdvertisementReceived;
    private static ushort s_echoIdentifier;
    private static ushort s_echoSequence;
    private static bool s_echoReply;
    private static ulong s_echoReplyTick;
    private static ulong s_packetsReceived;
    private static ulong s_packetsTransmitted;
    private static ulong s_packetsDropped;

    internal static bool IsInitialized => s_initialized;
    internal static bool HasGlobalAddress => s_globalConfigured;
    internal static byte GlobalPrefixLength => s_globalPrefixLength;
    internal static ulong PacketsReceived => s_packetsReceived;
    internal static ulong PacketsTransmitted => s_packetsTransmitted;
    internal static ulong PacketsDropped => s_packetsDropped;

    internal static bool Initialize()
    {
        s_neighbors = (Ipv6NeighborEntry*)Kernel.AllocateKernelMemory(
            (nuint)(sizeof(Ipv6NeighborEntry) * MaximumNeighbors), 16);
        if (s_neighbors == null) return false;
        Zero((byte*)s_neighbors, (nuint)(sizeof(Ipv6NeighborEntry) * MaximumNeighbors));
        byte* mac = stackalloc byte[6];
        NetworkDeviceRuntime.CopyMac(mac);
        fixed (byte* linkLocal = s_linkLocalStorage.Bytes)
        {
            Ipv6AddressUtility.Clear(linkLocal);
            linkLocal[0] = 0xFE;
            linkLocal[1] = 0x80;
            BuildInterfaceIdentifier(linkLocal + 8, mac);
            NetworkPolicyEngine.AddIpv6Route(linkLocal, 64, null, 0, 2, 1, true);
        }
        s_initialized = true;
        Kernel.ConsoleWrite("[IPv6] Link-local address ");
        fixed (byte* linkLocal = s_linkLocalStorage.Bytes) Ipv6AddressUtility.Print(linkLocal);
        Kernel.ConsoleWriteLine("");
        return true;
    }

    internal static bool ConfigureFromStorage(uint timeoutTicks)
    {
        if (!s_initialized) return false;
        byte* path = stackalloc byte[32];
        int pathLength = CopyAscii(path, 32, "CONFIG/NETWORK6.CFG");
        byte* content = stackalloc byte[4096];
        if (!StorageStack.ReadFile(path, pathLength, content, 4096, out int read) || read <= 0)
            return ConfigureSlaac(timeoutTicks);
        byte* mode = stackalloc byte[16];
        int modeLength = ReadConfigValue(content, read, "MODE", mode, 16);
        if (AsciiEquals(mode, modeLength, "DISABLED")) return true;
        if (AsciiEquals(mode, modeLength, "STATIC"))
        {
            byte* value = stackalloc byte[80];
            byte* address = stackalloc byte[16];
            byte* gateway = stackalloc byte[16];
            byte* dns = stackalloc byte[16];
            int length = ReadConfigValue(content, read, "ADDRESS", value, 80);
            if (!Ipv6AddressUtility.TryParsePrefix(value, length, address, out byte prefix)) return false;
            length = ReadConfigValue(content, read, "GATEWAY", value, 80);
            if (length > 0 && !Ipv6AddressUtility.TryParse(value, length, gateway)) return false;
            length = ReadConfigValue(content, read, "DNS", value, 80);
            if (length > 0 && !Ipv6AddressUtility.TryParse(value, length, dns)) return false;
            return ConfigureStatic(address, prefix, gateway, dns);
        }
        return ConfigureSlaac(timeoutTicks);
    }

    internal static bool ConfigureSlaacPersistent(uint timeoutTicks)
    {
        if (!SaveConfiguration(false, null, 64, null, null)) return false;
        return ConfigureSlaac(timeoutTicks);
    }

    internal static bool ConfigureStaticPersistent(byte* address, byte prefixLength, byte* gateway, byte* dns)
    {
        if (!ConfigureStatic(address, prefixLength, gateway, dns)) return false;
        return SaveConfiguration(true, address, prefixLength, gateway, dns);
    }

    internal static bool ConfigureSlaac(uint timeoutTicks)
    {
        if (!s_initialized) return false;
        s_routerAdvertisementReceived = false;
        SendRouterSolicitation();
        ulong deadline = Kernel.ClockTicks + (timeoutTicks == 0 ? 300UL : timeoutTicks);
        ulong resend = Kernel.ClockTicks + 100;
        while (Kernel.ClockTicks < deadline)
        {
            NetworkStack.PollReceiveOnly();
            if (s_routerAdvertisementReceived) return true;
            if (Kernel.ClockTicks >= resend)
            {
                SendRouterSolicitation();
                resend = Kernel.ClockTicks + 100;
            }
            Kernel.WaitForInterrupt();
        }
        // Link-local IPv6 remains operational even without a router advertisement.
        return true;
    }

    internal static bool ConfigureStatic(byte* address, byte prefixLength, byte* gateway, byte* dns)
    {
        if (!s_initialized || address == null || prefixLength > 128 ||
            Ipv6AddressUtility.IsZero(address) || Ipv6AddressUtility.IsMulticast(address)) return false;
        fixed (byte* global = s_globalStorage.Bytes) Ipv6AddressUtility.Copy(global, address);
        fixed (byte* storedGateway = s_gatewayStorage.Bytes)
        {
            Ipv6AddressUtility.Clear(storedGateway);
            if (gateway != null) Ipv6AddressUtility.Copy(storedGateway, gateway);
        }
        fixed (byte* storedDns = s_dnsStorage.Bytes)
        {
            Ipv6AddressUtility.Clear(storedDns);
            if (dns != null) Ipv6AddressUtility.Copy(storedDns, dns);
        }
        s_globalPrefixLength = prefixLength;
        s_globalConfigured = true;
        NetworkPolicyEngine.AddIpv6Route(address, prefixLength, null, 0, 2, 1, true);
        fixed (byte* storedGateway = s_gatewayStorage.Bytes)
        {
            if (!Ipv6AddressUtility.IsZero(storedGateway))
            {
                byte* zero = stackalloc byte[16];
                Ipv6AddressUtility.Clear(zero);
                NetworkPolicyEngine.AddIpv6Route(zero, 0, storedGateway, 100, 2, 1, true);
            }
        }
        SendUnsolicitedNeighborAdvertisement(address);
        return true;
    }

    internal static void Tick()
    {
        if (!s_initialized || s_neighbors == null) return;
        ulong now = Kernel.ClockTicks;
        for (int index = 0; index < MaximumNeighbors; index++)
        {
            Ipv6NeighborEntry* entry = &s_neighbors[index];
            if (entry->Used != 0 && now - entry->LastUsedTick > 60000) ZeroNeighbor(entry);
        }
    }

    internal static void ProcessEthernet(byte* frame, int frameLength)
    {
        if (!s_initialized || frame == null || frameLength < EthernetHeaderLength + Ipv6HeaderLength)
        { s_packetsDropped++; return; }
        byte* ipv6 = frame + EthernetHeaderLength;
        if ((ipv6[0] >> 4) != 6) { s_packetsDropped++; return; }
        int payloadLength = Read16(ipv6 + 4);
        if (payloadLength < 0 || EthernetHeaderLength + Ipv6HeaderLength + payloadLength > frameLength)
        { s_packetsDropped++; return; }
        byte nextHeader = ipv6[6];
        byte hopLimit = ipv6[7];
        byte* source = ipv6 + 8;
        byte* destination = ipv6 + 24;
        int offset = Ipv6HeaderLength;
        bool fragmented = false;
        if (!WalkExtensionHeaders(ipv6, payloadLength + Ipv6HeaderLength,
            ref nextHeader, ref offset, ref fragmented)) { s_packetsDropped++; return; }
        int transportLength = Ipv6HeaderLength + payloadLength - offset;
        if (transportLength < 0) { s_packetsDropped++; return; }
        byte* transport = ipv6 + offset;
        ushort sourcePort = 0;
        ushort destinationPort = 0;
        byte tcpFlags = 0;
        if ((nextHeader == NextHeaderTcp || nextHeader == NextHeaderUdp) && transportLength >= 4)
        {
            sourcePort = Read16(transport);
            destinationPort = Read16(transport + 2);
            if (nextHeader == NextHeaderTcp && transportLength >= 14) tcpFlags = transport[13];
        }
        NetworkPacketContext context = default;
        context.Family = NetworkProtocolFamily.IPv6;
        context.Chain = FirewallChain.PreRouting;
        context.Protocol = nextHeader;
        context.TcpFlags = tcpFlags;
        context.SourcePort = sourcePort;
        context.DestinationPort = destinationPort;
        context.IncomingInterface = 2;
        context.PacketLength = Ipv6HeaderLength + payloadLength;
        context.IsFragment = fragmented ? (byte)1 : (byte)0;
        { byte* contextSource = context.SourceAddressV6; { byte* contextDestination = context.DestinationAddressV6; {
            Ipv6AddressUtility.Copy(contextSource, source);
            Ipv6AddressUtility.Copy(contextDestination, destination);
        } } }
        if (!NetworkPolicyEngine.EvaluatePreRouting(&context)) { s_packetsDropped++; return; }
        bool local;
        { byte* translatedDestination = context.DestinationAddressV6; local = IsLocalAddress(translatedDestination) || IsAcceptedMulticast(translatedDestination); }
        if (!local)
        {
            if (hopLimit <= 1 || !NetworkPolicyEngine.EvaluateForward(&context))
            { s_packetsDropped++; return; }
            ipv6[7] = (byte)(hopLimit - 1);
            { byte* translatedSource = context.SourceAddressV6; { byte* translatedDestination = context.DestinationAddressV6; {
                Ipv6AddressUtility.Copy(ipv6 + 8, translatedSource);
                Ipv6AddressUtility.Copy(ipv6 + 24, translatedDestination);
            } } }
            RewriteTransportPortsAndChecksum(ipv6, offset, nextHeader, transportLength,
                context.SourcePort, context.DestinationPort);
            if (ForwardPacket(frame, EthernetHeaderLength + Ipv6HeaderLength + payloadLength,
                ipv6 + 24)) s_packetsTransmitted++; else s_packetsDropped++;
            return;
        }
        context.Chain = FirewallChain.Input;
        FirewallVerdict inputVerdict = NetworkPolicyEngine.Evaluate(&context);
        if (inputVerdict != FirewallVerdict.Accept)
        {
            if (inputVerdict == FirewallVerdict.Reject)
                SendIcmpV6Reject(frame, ipv6, Ipv6HeaderLength + payloadLength, &context);
            s_packetsDropped++;
            return;
        }
        { byte* translatedSource = context.SourceAddressV6; { byte* translatedDestination = context.DestinationAddressV6; {
            Ipv6AddressUtility.Copy(ipv6 + 8, translatedSource);
            Ipv6AddressUtility.Copy(ipv6 + 24, translatedDestination);
        } } }
        RewriteTransportPortsAndChecksum(ipv6, offset, nextHeader, transportLength,
            context.SourcePort, context.DestinationPort);
        source = ipv6 + 8;
        destination = ipv6 + 24;
        transport = ipv6 + offset;
        s_packetsReceived++;
        if (nextHeader == NextHeaderIcmpV6) ProcessIcmpV6(frame, source, destination, transport, transportLength);
        else if (nextHeader == NextHeaderUdp) ProcessUdp(source, destination, transport, transportLength);
        else if (nextHeader == NextHeaderTcp) ProcessTcp(source, destination, transport, transportLength);
    }

    internal static bool Ping(byte* target, int targetLength, uint timeoutTicks)
    {
        byte* destination = stackalloc byte[16];
        if (!Ipv6AddressUtility.TryParse(target, targetLength, destination))
        {
            Kernel.ConsoleWriteLine("ping6: numeric IPv6 address required in this release");
            return false;
        }
        byte* source = SelectSourceAddress(destination);
        if (source == null) { Kernel.ConsoleWriteLine("ping6: IPv6 is not configured"); return false; }
        byte* destinationMac = stackalloc byte[6];
        if (!ResolveNeighbor(destination, destinationMac, timeoutTicks))
        { Kernel.ConsoleWriteLine("ping6: neighbor discovery failed"); return false; }
        s_echoIdentifier = (ushort)(0xD600U | ((uint)Kernel.ClockTicks & 0xFFU));
        s_echoSequence++;
        s_echoReply = false;
        ulong start = Kernel.ClockTicks;
        fixed (byte* frame = s_transmitStorage.Bytes)
        {
            int dataLength = 32;
            int icmpLength = 8 + dataLength;
            WriteEthernetHeader(frame, destinationMac, EtherTypeIpv6);
            WriteIpv6Header(frame + EthernetHeaderLength, icmpLength, NextHeaderIcmpV6, 64, source, destination);
            byte* icmp = frame + EthernetHeaderLength + Ipv6HeaderLength;
            icmp[0] = IcmpV6EchoRequest; icmp[1] = 0;
            Write16(icmp + 2, 0);
            Write16(icmp + 4, s_echoIdentifier); Write16(icmp + 6, s_echoSequence);
            for (int index = 0; index < dataLength; index++) icmp[8 + index] = (byte)('a' + index % 26);
            Write16(icmp + 2, ComputeTransportChecksum(source, destination, NextHeaderIcmpV6, icmp, icmpLength));
            if (!SendFrame(frame, EthernetHeaderLength + Ipv6HeaderLength + icmpLength)) return false;
        }
        ulong deadline = start + (timeoutTicks == 0 ? 300UL : timeoutTicks);
        while (Kernel.ClockTicks < deadline)
        {
            NetworkStack.Poll();
            if (s_echoReply)
            {
                Kernel.ConsoleWrite("reply from "); Ipv6AddressUtility.Print(destination);
                Kernel.ConsoleWrite(" time="); Kernel.ConsoleWriteUnsigned(s_echoReplyTick - start);
                Kernel.ConsoleWriteLine(" ticks");
                return true;
            }
            Kernel.WaitForInterrupt();
        }
        Kernel.ConsoleWriteLine("request timed out");
        return false;
    }

    internal static bool SendUdpForSocket(NetworkSocket* socket, byte* payload, int payloadLength)
    {
        if (socket == null || socket->Family != NetworkAddressFamily.IPv6) return false;
        { byte* destination = socket->RemoteAddressV6; return SendUdp(socket, destination, socket->RemotePort, payload, payloadLength); }
    }

    internal static bool SendUdp(NetworkSocket* socket, byte* destination, ushort destinationPort,
        byte* payload, int payloadLength)
    {
        if (!s_initialized || destination == null || destinationPort == 0 || payloadLength < 0 || payloadLength > 1372)
            return false;
        byte* source = stackalloc byte[16];
        if (socket != null)
        {
            { byte* local = socket->LocalAddressV6; {
                if (!Ipv6AddressUtility.IsZero(local)) Ipv6AddressUtility.Copy(source, local);
                else Ipv6AddressUtility.Copy(source, SelectSourceAddress(destination));
            } }
        }
        else Ipv6AddressUtility.Copy(source, SelectSourceAddress(destination));
        if (Ipv6AddressUtility.IsZero(source)) return false;
        ushort sourcePort = socket == null ? (ushort)0 : socket->LocalPort;
        if (sourcePort == 0) return false;
        NetworkPacketContext context = default;
        context.Family = NetworkProtocolFamily.IPv6;
        context.Chain = FirewallChain.Output;
        context.Protocol = NextHeaderUdp;
        context.SourcePort = sourcePort;
        context.DestinationPort = destinationPort;
        context.OutgoingInterface = 2;
        context.PacketLength = Ipv6HeaderLength + 8 + payloadLength;
        if (socket != null) { context.OwnerProcessId = socket->OwnerProcessId; context.OwnerPersonality = socket->OwnerPersonality; }
        { byte* contextSource = context.SourceAddressV6; { byte* contextDestination = context.DestinationAddressV6; { Ipv6AddressUtility.Copy(contextSource, source); Ipv6AddressUtility.Copy(contextDestination, destination); } } }
        if (!NetworkPolicyEngine.EvaluateOutput(&context)) return false;
        { byte* contextSource = context.SourceAddressV6; { byte* contextDestination = context.DestinationAddressV6; {
            byte* destinationMac = stackalloc byte[6];
            if (!ResolveNeighbor(contextDestination, destinationMac, 120)) return false;
            fixed (byte* frame = s_transmitStorage.Bytes)
            {
                int udpLength = 8 + payloadLength;
                WriteEthernetHeader(frame, destinationMac, EtherTypeIpv6);
                WriteIpv6Header(frame + EthernetHeaderLength, udpLength, NextHeaderUdp, 64,
                    contextSource, contextDestination);
                byte* udp = frame + EthernetHeaderLength + Ipv6HeaderLength;
                Write16(udp, context.SourcePort); Write16(udp + 2, context.DestinationPort);
                Write16(udp + 4, (ushort)udpLength); Write16(udp + 6, 0);
                for (int index = 0; index < payloadLength; index++) udp[8 + index] = payload[index];
                ushort checksum = ComputeTransportChecksum(contextSource, contextDestination,
                    NextHeaderUdp, udp, udpLength);
                if (checksum == 0) checksum = 0xFFFF;
                Write16(udp + 6, checksum);
                return SendFrame(frame, EthernetHeaderLength + Ipv6HeaderLength + udpLength);
            }
        } } }
    }

    internal static bool SendTcpSegment(NetworkSocket* socket, byte flags, byte* payload,
        int payloadLength, bool trackRetransmission = false)
    {
        return SendTcpSegmentAtSequence(socket, flags, payload, payloadLength,
            socket == null ? 0 : socket->SendSequence, true, trackRetransmission);
    }

    internal static bool RetransmitTcpSegment(NetworkSocket* socket)
    {
        if (socket == null || socket->PendingFlags == 0 && socket->PendingLength == 0) return false;
        { byte* pending = socket->PendingBuffer; return SendTcpSegmentAtSequence(socket, socket->PendingFlags, pending,
                socket->PendingLength, socket->PendingSequence, false, false); }
    }

    private static bool SendTcpSegmentAtSequence(NetworkSocket* socket, byte flags, byte* payload,
        int payloadLength, uint sequence, bool advanceSequence, bool trackRetransmission)
    {
        if (socket == null || socket->Family != NetworkAddressFamily.IPv6 || socket->LocalPort == 0 ||
            socket->RemotePort == 0 || payloadLength < 0 || payloadLength > socket->MaximumSegmentSize) return false;
        byte* source = stackalloc byte[16];
        byte* destination = stackalloc byte[16];
        { byte* local = socket->LocalAddressV6; { byte* remote = socket->RemoteAddressV6; {
            if (Ipv6AddressUtility.IsZero(remote)) return false;
            Ipv6AddressUtility.Copy(destination, remote);
            if (Ipv6AddressUtility.IsZero(local)) Ipv6AddressUtility.Copy(source, SelectSourceAddress(remote));
            else Ipv6AddressUtility.Copy(source, local);
        } } }
        NetworkPacketContext context = default;
        context.Family = NetworkProtocolFamily.IPv6;
        context.Chain = FirewallChain.Output;
        context.Protocol = NextHeaderTcp;
        context.TcpFlags = flags;
        context.SourcePort = socket->LocalPort;
        context.DestinationPort = socket->RemotePort;
        context.OwnerProcessId = socket->OwnerProcessId;
        context.OwnerPersonality = socket->OwnerPersonality;
        context.OutgoingInterface = 2;
        context.PacketLength = Ipv6HeaderLength + 20 + payloadLength;
        { byte* contextSource = context.SourceAddressV6; { byte* contextDestination = context.DestinationAddressV6; { Ipv6AddressUtility.Copy(contextSource, source); Ipv6AddressUtility.Copy(contextDestination, destination); } } }
        if (!NetworkPolicyEngine.EvaluateOutput(&context)) return false;
        { byte* contextSource = context.SourceAddressV6; { byte* contextDestination = context.DestinationAddressV6; {
            byte* destinationMac = stackalloc byte[6];
            if (!ResolveNeighbor(contextDestination, destinationMac, 120)) return false;
            fixed (byte* frame = s_transmitStorage.Bytes)
            {
                int tcpLength = 20 + payloadLength;
                WriteEthernetHeader(frame, destinationMac, EtherTypeIpv6);
                WriteIpv6Header(frame + EthernetHeaderLength, tcpLength, NextHeaderTcp, 64,
                    contextSource, contextDestination);
                byte* tcp = frame + EthernetHeaderLength + Ipv6HeaderLength;
                Write16(tcp, context.SourcePort); Write16(tcp + 2, context.DestinationPort);
                Write32(tcp + 4, sequence); Write32(tcp + 8, socket->ReceiveSequence);
                tcp[12] = 5 << 4; tcp[13] = flags;
                ushort advertised = NetworkSocketManager.GetAdvertisedReceiveWindow(socket);
                Write16(tcp + 14, advertised); Write16(tcp + 16, 0); Write16(tcp + 18, 0);
                for (int index = 0; index < payloadLength; index++) tcp[20 + index] = payload[index];
                Write16(tcp + 16, ComputeTransportChecksum(contextSource, contextDestination,
                    NextHeaderTcp, tcp, tcpLength));
                if (!SendFrame(frame, EthernetHeaderLength + Ipv6HeaderLength + tcpLength)) return false;
                uint advance = (uint)payloadLength;
                if ((flags & 0x02) != 0) advance++;
                if ((flags & 0x01) != 0) advance++;
                if (trackRetransmission && advance != 0)
                    NetworkSocketManager.TrackTransmission(socket, sequence, flags, payload, payloadLength);
                if (advanceSequence) socket->SendSequence = sequence + advance;
                return true;
            }
        } } }
    }

    internal static void PrintStatus()
    {
        Kernel.ConsoleWrite("IPv6 link-local: ");
        fixed (byte* linkLocal = s_linkLocalStorage.Bytes) Ipv6AddressUtility.Print(linkLocal);
        Kernel.ConsoleWriteLine("");
        Kernel.ConsoleWrite("IPv6 global: ");
        if (s_globalConfigured)
        {
            fixed (byte* global = s_globalStorage.Bytes) Ipv6AddressUtility.Print(global);
            Kernel.ConsoleWrite("/"); Kernel.ConsoleWriteUnsigned(s_globalPrefixLength);
        }
        else Kernel.ConsoleWrite("not configured");
        Kernel.ConsoleWriteLine("");
        Kernel.ConsoleWrite("IPv6 gateway: ");
        fixed (byte* gateway = s_gatewayStorage.Bytes)
        {
            if (Ipv6AddressUtility.IsZero(gateway)) Kernel.ConsoleWrite("none");
            else Ipv6AddressUtility.Print(gateway);
        }
        Kernel.ConsoleWriteLine("");
        Kernel.ConsoleWrite("IPv6 RX/TX/drop: "); Kernel.ConsoleWriteUnsigned(s_packetsReceived);
        Kernel.ConsoleWrite("/"); Kernel.ConsoleWriteUnsigned(s_packetsTransmitted);
        Kernel.ConsoleWrite("/"); Kernel.ConsoleWriteUnsigned(s_packetsDropped); Kernel.ConsoleWriteLine("");
    }

    internal static void CopyLinkLocal(byte* destination)
    { fixed (byte* source = s_linkLocalStorage.Bytes) Ipv6AddressUtility.Copy(destination, source); }

    internal static void CopyGlobal(byte* destination)
    { fixed (byte* source = s_globalStorage.Bytes) Ipv6AddressUtility.Copy(destination, source); }

    private static void SendIcmpV6Reject(byte* incomingFrame, byte* rejectedIpv6,
        int rejectedLength, NetworkPacketContext* context)
    {
        if (incomingFrame == null || rejectedIpv6 == null || context == null || rejectedLength < Ipv6HeaderLength)
            return;
        byte originalNextHeader = rejectedIpv6[6];
        int originalOffset = Ipv6HeaderLength;
        bool fragmented = false;
        if (!WalkExtensionHeaders(rejectedIpv6, rejectedLength, ref originalNextHeader,
            ref originalOffset, ref fragmented)) return;
        if (originalNextHeader == NextHeaderIcmpV6 && originalOffset < rejectedLength &&
            rejectedIpv6[originalOffset] < 128) return;

        byte* source = stackalloc byte[16];
        byte* destination = stackalloc byte[16];
        { byte* contextSource = context->SourceAddressV6; { byte* contextDestination = context->DestinationAddressV6; {
            Ipv6AddressUtility.Copy(destination, contextSource);
            if (IsLocalAddress(contextDestination)) Ipv6AddressUtility.Copy(source, contextDestination);
            else
            {
                byte* selected = SelectSourceAddress(contextSource);
                if (selected == null) return;
                Ipv6AddressUtility.Copy(source, selected);
            }
        } } }
        int included = rejectedLength;
        if (included > 1232) included = 1232;
        int icmpLength = 8 + included;
        fixed (byte* response = s_transmitStorage.Bytes)
        {
            WriteEthernetHeader(response, incomingFrame + 6, EtherTypeIpv6);
            WriteIpv6Header(response + EthernetHeaderLength, icmpLength, NextHeaderIcmpV6,
                64, source, destination);
            byte* icmp = response + EthernetHeaderLength + Ipv6HeaderLength;
            icmp[0] = 1; // Destination Unreachable
            icmp[1] = 1; // Communication with destination administratively prohibited
            Write16(icmp + 2, 0);
            Write32(icmp + 4, 0);
            for (int index = 0; index < included; index++) icmp[8 + index] = rejectedIpv6[index];
            Write16(icmp + 2, ComputeTransportChecksum(source, destination,
                NextHeaderIcmpV6, icmp, icmpLength));
            SendFrame(response, EthernetHeaderLength + Ipv6HeaderLength + icmpLength);
        }
    }

    private static void ProcessIcmpV6(byte* frame, byte* source, byte* destination,
        byte* icmp, int length)
    {
        if (length < 4) return;
        ushort received = Read16(icmp + 2);
        Write16(icmp + 2, 0);
        ushort calculated = ComputeTransportChecksum(source, destination, NextHeaderIcmpV6, icmp, length);
        Write16(icmp + 2, received);
        if (received != calculated) { s_packetsDropped++; return; }
        if (icmp[0] == IcmpV6EchoReply && length >= 8 &&
            Read16(icmp + 4) == s_echoIdentifier && Read16(icmp + 6) == s_echoSequence)
        { s_echoReply = true; s_echoReplyTick = Kernel.ClockTicks; return; }
        if (icmp[0] == IcmpV6EchoRequest && length >= 8 && IsLocalAddress(destination))
        { SendEchoReply(frame, source, destination, icmp, length); return; }
        if (icmp[0] == IcmpV6NeighborSolicitation) ProcessNeighborSolicitation(frame, source, destination, icmp, length);
        else if (icmp[0] == IcmpV6NeighborAdvertisement) ProcessNeighborAdvertisement(source, icmp, length);
        else if (icmp[0] == IcmpV6RouterAdvertisement) ProcessRouterAdvertisement(source, icmp, length);
    }

    private static void ProcessUdp(byte* source, byte* destination, byte* udp, int length)
    {
        if (length < 8) return;
        int udpLength = Read16(udp + 4);
        if (udpLength < 8 || udpLength > length) return;
        ushort checksum = Read16(udp + 6);
        if (checksum == 0) return;
        Write16(udp + 6, 0);
        ushort calculated = ComputeTransportChecksum(source, destination, NextHeaderUdp, udp, udpLength);
        Write16(udp + 6, checksum);
        if (checksum != calculated) return;
        NetworkSocketManager.HandleUdpV6(source, Read16(udp), destination, Read16(udp + 2),
            udp + 8, udpLength - 8);
    }

    private static void ProcessTcp(byte* source, byte* destination, byte* tcp, int length)
    {
        if (length < 20) return;
        int headerLength = (tcp[12] >> 4) * 4;
        if (headerLength < 20 || headerLength > length) return;
        ushort received = Read16(tcp + 16);
        Write16(tcp + 16, 0);
        ushort calculated = ComputeTransportChecksum(source, destination, NextHeaderTcp, tcp, length);
        Write16(tcp + 16, received);
        if (received != calculated) return;
        NetworkSocketManager.HandleTcpV6(source, Read16(tcp), destination, Read16(tcp + 2),
            Read32(tcp + 4), Read32(tcp + 8), Read16(tcp + 14), tcp[13],
            tcp + headerLength, length - headerLength);
    }

    private static void ProcessNeighborSolicitation(byte* frame, byte* source, byte* destination,
        byte* icmp, int length)
    {
        if (length < 24 || !IsLocalAddress(icmp + 8)) return;
        if (!Ipv6AddressUtility.IsZero(source)) AddNeighbor(source, frame + 6);
        SendNeighborAdvertisement(source, frame + 6, icmp + 8, true);
    }

    private static void ProcessNeighborAdvertisement(byte* source, byte* icmp, int length)
    {
        if (length < 24) return;
        byte* mac = null;
        int position = 24;
        while (position + 2 <= length)
        {
            byte type = icmp[position];
            int optionLength = icmp[position + 1] * 8;
            if (optionLength < 8 || position + optionLength > length) break;
            if (type == 2 && optionLength >= 8) { mac = icmp + position + 2; break; }
            position += optionLength;
        }
        if (mac != null) AddNeighbor(icmp + 8, mac);
        else if (!Ipv6AddressUtility.IsZero(source)) { }
    }

    private static void ProcessRouterAdvertisement(byte* source, byte* icmp, int length)
    {
        if (length < 16 || !Ipv6AddressUtility.IsLinkLocal(source)) return;
        ushort routerLifetime = Read16(icmp + 6);
        if (routerLifetime != 0)
        {
            fixed (byte* gateway = s_gatewayStorage.Bytes) Ipv6AddressUtility.Copy(gateway, source);
            byte* zero = stackalloc byte[16]; Ipv6AddressUtility.Clear(zero);
            NetworkPolicyEngine.AddIpv6Route(zero, 0, source, 100, 2, 1, true);
        }
        int position = 16;
        byte* address = stackalloc byte[16];
        byte* mac = stackalloc byte[6];
        while (position + 2 <= length)
        {
            byte type = icmp[position];
            int optionLength = icmp[position + 1] * 8;
            if (optionLength < 8 || position + optionLength > length) break;
            if (type == 3 && optionLength >= 32)
            {
                byte prefixLength = icmp[position + 2];
                byte flags = icmp[position + 3];
                if ((flags & 0x40) != 0 && prefixLength == 64)
                {
                    for (int index = 0; index < 8; index++) address[index] = icmp[position + 16 + index];
                    NetworkDeviceRuntime.CopyMac(mac);
                    BuildInterfaceIdentifier(address + 8, mac);
                    fixed (byte* global = s_globalStorage.Bytes) Ipv6AddressUtility.Copy(global, address);
                    s_globalPrefixLength = 64;
                    s_globalConfigured = true;
                    NetworkPolicyEngine.AddIpv6Route(address, 64, null, 0, 2, 1, true);
                    SendUnsolicitedNeighborAdvertisement(address);
                }
            }
            else if (type == 25 && optionLength >= 24)
            {
                fixed (byte* dns = s_dnsStorage.Bytes) Ipv6AddressUtility.Copy(dns, icmp + position + 8);
            }
            position += optionLength;
        }
        s_routerAdvertisementReceived = true;
    }

    private static void SendEchoReply(byte* requestFrame, byte* source, byte* destination,
        byte* request, int length)
    {
        fixed (byte* frame = s_transmitStorage.Bytes)
        {
            WriteEthernetHeader(frame, requestFrame + 6, EtherTypeIpv6);
            WriteIpv6Header(frame + EthernetHeaderLength, length, NextHeaderIcmpV6, 64, destination, source);
            byte* response = frame + EthernetHeaderLength + Ipv6HeaderLength;
            for (int index = 0; index < length; index++) response[index] = request[index];
            response[0] = IcmpV6EchoReply; Write16(response + 2, 0);
            Write16(response + 2, ComputeTransportChecksum(destination, source,
                NextHeaderIcmpV6, response, length));
            SendFrame(frame, EthernetHeaderLength + Ipv6HeaderLength + length);
        }
    }

    private static void SendRouterSolicitation()
    {
        byte* destination = stackalloc byte[16];
        Ipv6AddressUtility.Clear(destination); destination[0] = 0xFF; destination[1] = 0x02; destination[15] = 0x02;
        byte* destinationMac = stackalloc byte[6]; MulticastMac(destination, destinationMac);
        fixed (byte* source = s_linkLocalStorage.Bytes)
        fixed (byte* frame = s_transmitStorage.Bytes)
        {
            int length = 16;
            WriteEthernetHeader(frame, destinationMac, EtherTypeIpv6);
            WriteIpv6Header(frame + EthernetHeaderLength, length, NextHeaderIcmpV6, 255, source, destination);
            byte* icmp = frame + EthernetHeaderLength + Ipv6HeaderLength;
            for (int index = 0; index < length; index++) icmp[index] = 0;
            icmp[0] = IcmpV6RouterSolicitation;
            icmp[8] = 1; icmp[9] = 1;
            NetworkDeviceRuntime.CopyMac(icmp + 10);
            Write16(icmp + 2, ComputeTransportChecksum(source, destination,
                NextHeaderIcmpV6, icmp, length));
            SendFrame(frame, EthernetHeaderLength + Ipv6HeaderLength + length);
        }
    }

    private static void SendNeighborSolicitation(byte* target)
    {
        byte* destination = stackalloc byte[16];
        BuildSolicitedNodeMulticast(target, destination);
        byte* destinationMac = stackalloc byte[6]; MulticastMac(destination, destinationMac);
        fixed (byte* source = s_linkLocalStorage.Bytes)
        fixed (byte* frame = s_transmitStorage.Bytes)
        {
            int length = 32;
            WriteEthernetHeader(frame, destinationMac, EtherTypeIpv6);
            WriteIpv6Header(frame + EthernetHeaderLength, length, NextHeaderIcmpV6, 255, source, destination);
            byte* icmp = frame + EthernetHeaderLength + Ipv6HeaderLength;
            for (int index = 0; index < length; index++) icmp[index] = 0;
            icmp[0] = IcmpV6NeighborSolicitation;
            Ipv6AddressUtility.Copy(icmp + 8, target);
            icmp[24] = 1; icmp[25] = 1; NetworkDeviceRuntime.CopyMac(icmp + 26);
            Write16(icmp + 2, ComputeTransportChecksum(source, destination,
                NextHeaderIcmpV6, icmp, length));
            SendFrame(frame, EthernetHeaderLength + Ipv6HeaderLength + length);
        }
    }

    private static void SendNeighborAdvertisement(byte* destination, byte* destinationMac,
        byte* target, bool solicited)
    {
        byte* source = IsLocalAddress(target) ? target : SelectSourceAddress(destination);
        if (source == null) return;
        fixed (byte* frame = s_transmitStorage.Bytes)
        {
            int length = 32;
            WriteEthernetHeader(frame, destinationMac, EtherTypeIpv6);
            WriteIpv6Header(frame + EthernetHeaderLength, length, NextHeaderIcmpV6, 255, source, destination);
            byte* icmp = frame + EthernetHeaderLength + Ipv6HeaderLength;
            for (int index = 0; index < length; index++) icmp[index] = 0;
            icmp[0] = IcmpV6NeighborAdvertisement;
            icmp[4] = (byte)(0x20 | (solicited ? 0x40 : 0));
            Ipv6AddressUtility.Copy(icmp + 8, target);
            icmp[24] = 2; icmp[25] = 1; NetworkDeviceRuntime.CopyMac(icmp + 26);
            Write16(icmp + 2, ComputeTransportChecksum(source, destination,
                NextHeaderIcmpV6, icmp, length));
            SendFrame(frame, EthernetHeaderLength + Ipv6HeaderLength + length);
        }
    }

    private static void SendUnsolicitedNeighborAdvertisement(byte* target)
    {
        byte* destination = stackalloc byte[16]; Ipv6AddressUtility.Clear(destination);
        destination[0] = 0xFF; destination[1] = 0x02; destination[15] = 0x01;
        byte* mac = stackalloc byte[6]; MulticastMac(destination, mac);
        SendNeighborAdvertisement(destination, mac, target, false);
    }

    private static bool ResolveNeighbor(byte* destination, byte* mac, uint timeoutTicks)
    {
        if (Ipv6AddressUtility.IsMulticast(destination)) { MulticastMac(destination, mac); return true; }
        byte* nextHop = stackalloc byte[16];
        if (!NetworkPolicyEngine.TryResolveIpv6Route(destination, nextHop, out byte interfaceIndex) || interfaceIndex != 2)
        {
            // Link-local destinations are always directly connected.
            if (!Ipv6AddressUtility.IsLinkLocal(destination)) return false;
            Ipv6AddressUtility.Copy(nextHop, destination);
        }
        if (FindNeighbor(nextHop, mac)) return true;
        SendNeighborSolicitation(nextHop);
        ulong deadline = Kernel.ClockTicks + (timeoutTicks == 0 ? 100UL : timeoutTicks);
        ulong resend = Kernel.ClockTicks + 30;
        while (Kernel.ClockTicks < deadline)
        {
            NetworkStack.PollReceiveOnly();
            if (FindNeighbor(nextHop, mac)) return true;
            if (Kernel.ClockTicks >= resend) { SendNeighborSolicitation(nextHop); resend = Kernel.ClockTicks + 30; }
            Kernel.WaitForInterrupt();
        }
        return false;
    }

    private static bool ForwardPacket(byte* frame, int length, byte* destination)
    {
        byte* mac = stackalloc byte[6];
        if (!ResolveNeighbor(destination, mac, 80)) return false;
        for (int index = 0; index < 6; index++) frame[index] = mac[index];
        NetworkDeviceRuntime.CopyMac(frame + 6);
        return NetworkDeviceRuntime.Send(frame, length);
    }

    private static bool WalkExtensionHeaders(byte* ipv6, int totalLength, ref byte nextHeader,
        ref int offset, ref bool fragmented)
    {
        int guard = 0;
        while (guard++ < 8)
        {
            if (nextHeader == NextHeaderHopByHop || nextHeader == NextHeaderRouting ||
                nextHeader == NextHeaderDestination)
            {
                if (offset + 2 > totalLength) return false;
                byte newHeader = ipv6[offset];
                int extensionLength = (ipv6[offset + 1] + 1) * 8;
                if (extensionLength < 8 || offset + extensionLength > totalLength) return false;
                nextHeader = newHeader; offset += extensionLength; continue;
            }
            if (nextHeader == NextHeaderFragment)
            {
                if (offset + 8 > totalLength) return false;
                ushort fragment = Read16(ipv6 + offset + 2);
                fragmented = (fragment & 0xFFF9) != 0;
                nextHeader = ipv6[offset]; offset += 8;
                if (fragmented) return false;
                continue;
            }
            return true;
        }
        return false;
    }

    private static void RewriteTransportPortsAndChecksum(byte* ipv6, int offset, byte protocol,
        int transportLength, ushort sourcePort, ushort destinationPort)
    {
        byte* transport = ipv6 + offset;
        int checksumOffset;
        if (protocol == NextHeaderTcp)
        {
            if (transportLength < 20) return;
            Write16(transport, sourcePort); Write16(transport + 2, destinationPort);
            checksumOffset = 16;
        }
        else if (protocol == NextHeaderUdp)
        {
            if (transportLength < 8) return;
            Write16(transport, sourcePort); Write16(transport + 2, destinationPort);
            checksumOffset = 6;
        }
        else if (protocol == NextHeaderIcmpV6)
        {
            if (transportLength < 4) return;
            checksumOffset = 2;
        }
        else return;
        Write16(transport + checksumOffset, 0);
        ushort checksum = ComputeTransportChecksum(ipv6 + 8, ipv6 + 24, protocol, transport, transportLength);
        if (checksum == 0) checksum = 0xFFFF;
        Write16(transport + checksumOffset, checksum);
    }

    private static bool IsLocalAddress(byte* address)
    {
        fixed (byte* linkLocal = s_linkLocalStorage.Bytes)
            if (Ipv6AddressUtility.Equals(address, linkLocal)) return true;
        if (s_globalConfigured)
            fixed (byte* global = s_globalStorage.Bytes)
                if (Ipv6AddressUtility.Equals(address, global)) return true;
        return false;
    }

    private static bool IsAcceptedMulticast(byte* address)
    {
        if (!Ipv6AddressUtility.IsMulticast(address)) return false;
        if (address[0] == 0xFF && address[1] == 0x02 && address[15] == 0x01) return true;
        if (address[0] == 0xFF && address[1] == 0x02 && address[15] == 0x02) return true;
        byte* local = stackalloc byte[16];
        BuildSolicitedNodeMulticast(SelectSourceAddress(address), local);
        return Ipv6AddressUtility.Equals(address, local);
    }

    private static byte* SelectSourceAddress(byte* destination)
    {
        if (destination == null) return null;
        if (!Ipv6AddressUtility.IsLinkLocal(destination) && s_globalConfigured)
        {
            fixed (byte* global = s_globalStorage.Bytes) return global;
        }
        fixed (byte* linkLocal = s_linkLocalStorage.Bytes) return linkLocal;
    }

    private static void AddNeighbor(byte* address, byte* mac)
    {
        if (address == null || mac == null || Ipv6AddressUtility.IsZero(address) ||
            Ipv6AddressUtility.IsMulticast(address)) return;
        int slot = -1;
        ulong oldest = 0xFFFFFFFFFFFFFFFFUL;
        for (int index = 0; index < MaximumNeighbors; index++)
        {
            Ipv6NeighborEntry* entry = &s_neighbors[index];
            { byte* stored = entry->Address; if (entry->Used != 0 && Ipv6AddressUtility.Equals(stored, address)) { slot = index; break; } }
            if (entry->Used == 0) { slot = index; break; }
            if (entry->LastUsedTick < oldest) { oldest = entry->LastUsedTick; slot = index; }
        }
        if (slot < 0) return;
        Ipv6NeighborEntry* target = &s_neighbors[slot];
        target->Used = 1; target->State = 2; target->LastUsedTick = Kernel.ClockTicks;
        { byte* storedAddress = target->Address; Ipv6AddressUtility.Copy(storedAddress, address); }
        { byte* storedMac = target->Mac; for (int index = 0; index < 6; index++) storedMac[index] = mac[index]; }
    }

    private static bool FindNeighbor(byte* address, byte* mac)
    {
        for (int index = 0; index < MaximumNeighbors; index++)
        {
            Ipv6NeighborEntry* entry = &s_neighbors[index];
            if (entry->Used == 0) continue;
            { byte* storedAddress = entry->Address; {
                if (!Ipv6AddressUtility.Equals(storedAddress, address)) continue;
            } }
            { byte* storedMac = entry->Mac; for (int byteIndex = 0; byteIndex < 6; byteIndex++) mac[byteIndex] = storedMac[byteIndex]; }
            entry->LastUsedTick = Kernel.ClockTicks;
            return true;
        }
        return false;
    }

    private static void BuildInterfaceIdentifier(byte* destination, byte* mac)
    {
        destination[0] = (byte)(mac[0] ^ 0x02); destination[1] = mac[1]; destination[2] = mac[2];
        destination[3] = 0xFF; destination[4] = 0xFE;
        destination[5] = mac[3]; destination[6] = mac[4]; destination[7] = mac[5];
    }

    private static void BuildSolicitedNodeMulticast(byte* address, byte* destination)
    {
        Ipv6AddressUtility.Clear(destination);
        destination[0] = 0xFF; destination[1] = 0x02; destination[11] = 0x01; destination[12] = 0xFF;
        if (address != null) { destination[13] = address[13]; destination[14] = address[14]; destination[15] = address[15]; }
    }

    private static void MulticastMac(byte* address, byte* mac)
    {
        mac[0] = 0x33; mac[1] = 0x33;
        mac[2] = address[12]; mac[3] = address[13]; mac[4] = address[14]; mac[5] = address[15];
    }

    private static void WriteEthernetHeader(byte* frame, byte* destinationMac, ushort etherType)
    {
        for (int index = 0; index < 6; index++) frame[index] = destinationMac[index];
        NetworkDeviceRuntime.CopyMac(frame + 6);
        Write16(frame + 12, etherType);
    }

    private static void WriteIpv6Header(byte* header, int payloadLength, byte nextHeader,
        byte hopLimit, byte* source, byte* destination)
    {
        for (int index = 0; index < Ipv6HeaderLength; index++) header[index] = 0;
        header[0] = 0x60;
        Write16(header + 4, (ushort)payloadLength);
        header[6] = nextHeader; header[7] = hopLimit;
        Ipv6AddressUtility.Copy(header + 8, source); Ipv6AddressUtility.Copy(header + 24, destination);
    }

    private static bool SendFrame(byte* frame, int length)
    {
        bool sent = NetworkDeviceRuntime.Send(frame, length);
        if (sent) s_packetsTransmitted++; else s_packetsDropped++;
        return sent;
    }

    private static ushort ComputeTransportChecksum(byte* source, byte* destination,
        byte nextHeader, byte* payload, int length)
    {
        uint sum = 0;
        sum = AddChecksumBytes(source, 16, sum);
        sum = AddChecksumBytes(destination, 16, sum);
        sum += (uint)(length >> 16); sum += (uint)(length & 0xFFFF);
        sum += nextHeader;
        sum = AddChecksumBytes(payload, length, sum);
        while ((sum >> 16) != 0) sum = (sum & 0xFFFF) + (sum >> 16);
        return (ushort)~sum;
    }

    private static uint AddChecksumBytes(byte* data, int length, uint sum)
    {
        int index = 0;
        while (index + 1 < length) { sum += (uint)((data[index] << 8) | data[index + 1]); index += 2; }
        if (index < length) sum += (uint)(data[index] << 8);
        return sum;
    }

    private static bool SaveConfiguration(bool useStatic, byte* address, byte prefixLength, byte* gateway, byte* dns)
    {
        byte* content = stackalloc byte[4096];
        for (int index = 0; index < 4096; index++) content[index] = 0;
        int position = 0;
        AppendAscii(content, 4096, ref position, "DEFENDER-NETWORK6-V1\r\nMODE=");
        AppendAscii(content, 4096, ref position, useStatic ? "STATIC\r\nADDRESS=" : "SLAAC\r\nADDRESS=::");
        if (useStatic) AppendIpv6(content, 4096, ref position, address);
        AppendAscii(content, 4096, ref position, "/"); AppendUnsigned(content, 4096, ref position, prefixLength);
        AppendAscii(content, 4096, ref position, "\r\nGATEWAY=");
        if (gateway == null || Ipv6AddressUtility.IsZero(gateway)) AppendAscii(content, 4096, ref position, "::");
        else AppendIpv6(content, 4096, ref position, gateway);
        AppendAscii(content, 4096, ref position, "\r\nDNS=");
        if (dns == null || Ipv6AddressUtility.IsZero(dns)) AppendAscii(content, 4096, ref position, "::");
        else AppendIpv6(content, 4096, ref position, dns);
        AppendAscii(content, 4096, ref position, "\r\n");
        byte* path = stackalloc byte[32];
        int pathLength = CopyAscii(path, 32, "CONFIG/NETWORK6.CFG");
        return StorageStack.WriteFileInPlace(path, pathLength, content, position);
    }

    private static void AppendAscii(byte* destination, int capacity, ref int position, string value)
    {
        fixed (char* characters = value)
        {
            int length = value.Length;
            for (int index = 0; index < length && position < capacity; index++)
                destination[position++] = (byte)characters[index];
        }
    }

    private static void AppendUnsigned(byte* destination, int capacity, ref int position, uint value)
    {
        byte* digits = stackalloc byte[10]; int count = 0;
        do { digits[count++] = (byte)('0' + value % 10); value /= 10; } while (value != 0 && count < 10);
        while (count > 0 && position < capacity) destination[position++] = digits[--count];
    }

    private static void AppendIpv6(byte* destination, int capacity, ref int position, byte* address)
    {
        if (address == null) { AppendAscii(destination, capacity, ref position, "::"); return; }
        const string hex = "0123456789abcdef";
        for (int group = 0; group < 8; group++)
        {
            if (group != 0 && position < capacity) destination[position++] = (byte)':';
            ushort value = (ushort)((address[group * 2] << 8) | address[group * 2 + 1]);
            bool emitted = false;
            for (int shift = 12; shift >= 0; shift -= 4)
            {
                int nibble = (value >> shift) & 0xF;
                if (!emitted && nibble == 0 && shift != 0) continue;
                emitted = true;
                if (position < capacity) destination[position++] = (byte)hex[nibble];
            }
        }
    }

    private static int ReadConfigValue(byte* config, int length, string key, byte* destination, int capacity)
    {
        fixed (char* keyCharacters = key)
        {
            int keyLength = *(int*)((byte*)keyCharacters - sizeof(int));
            for (int position = 0; position + keyLength + 1 <= length; position++)
            {
                bool lineStart = position == 0 || config[position - 1] == (byte)'\n';
                if (!lineStart) continue;
                bool match = true;
                for (int index = 0; index < keyLength; index++)
                    if (config[position + index] != (byte)keyCharacters[index]) { match = false; break; }
                if (!match || config[position + keyLength] != (byte)'=') continue;
                int source = position + keyLength + 1; int written = 0;
                while (source < length && config[source] != 0 && config[source] != (byte)'\r' &&
                    config[source] != (byte)'\n' && written + 1 < capacity) destination[written++] = config[source++];
                destination[written] = 0; return written;
            }
        }
        if (capacity > 0) destination[0] = 0;
        return 0;
    }

    private static bool AsciiEquals(byte* value, int length, string expected)
    {
        fixed (char* characters = expected)
        {
            int expectedLength = expected.Length;
            if (length != expectedLength) return false;
            for (int index = 0; index < length; index++)
            {
                byte left = value[index]; byte right = (byte)characters[index];
                if (left >= (byte)'a' && left <= (byte)'z') left = (byte)(left - 32);
                if (right >= (byte)'a' && right <= (byte)'z') right = (byte)(right - 32);
                if (left != right) return false;
            }
            return true;
        }
    }

    private static int CopyAscii(byte* destination, int capacity, string value)
    {
        fixed (char* characters = value)
        {
            int length = value.Length;
            if (length >= capacity) length = capacity - 1;
            for (int index = 0; index < length; index++) destination[index] = (byte)characters[index];
            destination[length] = 0; return length;
        }
    }

    private static ushort Read16(byte* data) => (ushort)((data[0] << 8) | data[1]);
    private static uint Read32(byte* data) => ((uint)data[0] << 24) | ((uint)data[1] << 16) | ((uint)data[2] << 8) | data[3];
    private static void Write16(byte* data, ushort value) { data[0] = (byte)(value >> 8); data[1] = (byte)value; }
    private static void Write32(byte* data, uint value)
    { data[0] = (byte)(value >> 24); data[1] = (byte)(value >> 16); data[2] = (byte)(value >> 8); data[3] = (byte)value; }
    private static void Zero(byte* data, nuint length) { for (nuint index = 0; index < length; index++) data[index] = 0; }
    private static void ZeroNeighbor(Ipv6NeighborEntry* entry) => Zero((byte*)entry, (nuint)sizeof(Ipv6NeighborEntry));
}

internal static unsafe partial class NetworkSocketManager
{
    internal static bool BindV6(int handle, byte* address, ushort port)
    {
        NetworkSocket* socket = Get(handle);
        if (socket == null || socket->Family != NetworkAddressFamily.IPv6 || address == null) return false;
        if (port == 0) port = NextEphemeralPort();
        NetworkSocket* sockets = Sockets();
        for (int index = 0; index < MaximumSockets; index++)
        {
            NetworkSocket* other = (NetworkSocket*)((byte*)sockets + index * SocketStride);
            if (other == socket || other->Used == 0 || other->Family != NetworkAddressFamily.IPv6) continue;
            if (other->LocalPort != port) continue;
            { byte* otherAddress = other->LocalAddressV6; if (Ipv6AddressUtility.IsZero(otherAddress) || Ipv6AddressUtility.IsZero(address) ||
                    Ipv6AddressUtility.Equals(otherAddress, address)) return false; }
        }
        { byte* local = socket->LocalAddressV6; Ipv6AddressUtility.Copy(local, address); }
        socket->LocalPort = port; socket->State = NetworkSocketState.Bound;
        return true;
    }

    internal static bool ConnectV6(int handle, byte* address, ushort port, uint timeoutTicks)
    {
        NetworkSocket* socket = Get(handle);
        if (socket == null || socket->Family != NetworkAddressFamily.IPv6 || address == null ||
            Ipv6AddressUtility.IsZero(address) || port == 0) return false;
        { byte* remote = socket->RemoteAddressV6; Ipv6AddressUtility.Copy(remote, address); }
        socket->RemotePort = port;
        { byte* local = socket->LocalAddressV6; {
            if (Ipv6AddressUtility.IsZero(local))
            {
                if (Ipv6NetworkStack.HasGlobalAddress) Ipv6NetworkStack.CopyGlobal(local);
                else Ipv6NetworkStack.CopyLinkLocal(local);
            }
        } }
        if (socket->Type == NetworkSocketType.Datagram)
        { socket->State = NetworkSocketState.Established; return true; }
        socket->SendSequence = (uint)(Kernel.ClockTicks ^ ((ulong)socket->LocalPort << 16) ^ port);
        if (socket->SendSequence == 0) socket->SendSequence = 1;
        socket->ReceiveSequence = 0; socket->State = NetworkSocketState.SynSent;
        if (!Ipv6NetworkStack.SendTcpSegment(socket, 0x02, null, 0, true))
        { socket->State = NetworkSocketState.Error; return false; }
        ulong deadline = Kernel.ClockTicks + (timeoutTicks == 0 ? 300UL : timeoutTicks);
        while (Kernel.ClockTicks < deadline)
        {
            NetworkStack.Poll();
            if (socket->State == NetworkSocketState.Established) return true;
            if (socket->State == NetworkSocketState.Error) return false;
            Kernel.WaitForInterrupt();
        }
        socket->LastError = -110; socket->State = NetworkSocketState.Error; return false;
    }

    internal static int SendToV6(int handle, byte* address, ushort port, byte* data, int length)
    {
        NetworkSocket* socket = Get(handle);
        if (socket == null || socket->Family != NetworkAddressFamily.IPv6 ||
            socket->Type != NetworkSocketType.Datagram || address == null || data == null ||
            length < 0 || length > 1372 || port == 0) return -22;
        return Ipv6NetworkStack.SendUdp(socket, address, port, data, length) ? length : -5;
    }

    internal static int ReceiveFromV6(int handle, byte* destination, int capacity, uint timeoutTicks,
        byte* sourceAddress, out ushort sourcePort)
    {
        sourcePort = 0;
        NetworkSocket* socket = Get(handle);
        if (socket == null || socket->Family != NetworkAddressFamily.IPv6 ||
            socket->Type != NetworkSocketType.Datagram || sourceAddress == null) return -22;
        int read = Receive(handle, destination, capacity, timeoutTicks);
        if (read < 0) return read;
        { byte* last = socket->LastReceiveAddressV6; Ipv6AddressUtility.Copy(sourceAddress, last); }
        sourcePort = socket->LastReceivePort;
        return read;
    }

    internal static bool GetPeerV6(int handle, byte* address, out ushort port)
    {
        port = 0;
        NetworkSocket* socket = Get(handle);
        if (socket == null || socket->Family != NetworkAddressFamily.IPv6 || address == null || socket->RemotePort == 0)
            return false;
        { byte* remote = socket->RemoteAddressV6; { if (Ipv6AddressUtility.IsZero(remote)) return false; Ipv6AddressUtility.Copy(address, remote); } }
        port = socket->RemotePort; return true;
    }

    internal static void HandleUdpV6(byte* sourceAddress, ushort sourcePort, byte* destinationAddress,
        ushort destinationPort, byte* payload, int length)
    {
        NetworkSocket* sockets = Sockets();
        for (int index = 0; index < MaximumSockets; index++)
        {
            NetworkSocket* socket = (NetworkSocket*)((byte*)sockets + index * SocketStride);
            if (socket->Used == 0 || socket->Family != NetworkAddressFamily.IPv6 ||
                socket->Type != NetworkSocketType.Datagram || socket->LocalPort != destinationPort) continue;
            { byte* local = socket->LocalAddressV6; if (!Ipv6AddressUtility.IsZero(local) && !Ipv6AddressUtility.Equals(local, destinationAddress)) continue; }
            if (socket->State == NetworkSocketState.Established)
            {
                { byte* remote = socket->RemoteAddressV6; if (!Ipv6AddressUtility.Equals(remote, sourceAddress) || socket->RemotePort != sourcePort) continue; }
            }
            if (socket->ReceiveLength > socket->ReceiveOffset) continue;
            socket->ReceiveOffset = 0; socket->ReceiveLength = 0;
            { byte* last = socket->LastReceiveAddressV6; Ipv6AddressUtility.Copy(last, sourceAddress); }
            socket->LastReceivePort = sourcePort;
            QueueReceive(socket, payload, length);
        }
    }

    internal static void HandleTcpV6(byte* sourceAddress, ushort sourcePort, byte* destinationAddress,
        ushort destinationPort, uint sequence, uint acknowledgment, ushort peerWindow,
        byte flags, byte* payload, int length)
    {
        NetworkSocket* sockets = Sockets();
        for (int index = 0; index < MaximumSockets; index++)
        {
            NetworkSocket* socket = (NetworkSocket*)((byte*)sockets + index * SocketStride);
            if (socket->Used == 0 || socket->Family != NetworkAddressFamily.IPv6 ||
                socket->Type != NetworkSocketType.Stream || socket->State == NetworkSocketState.Listening ||
                socket->LocalPort != destinationPort || socket->RemotePort != sourcePort) continue;
            { byte* remote = socket->RemoteAddressV6; if (!Ipv6AddressUtility.Equals(remote, sourceAddress)) continue; }
            if ((flags & 0x04) != 0) { socket->State = NetworkSocketState.Error; socket->LastError = -104; return; }
            socket->PeerWindow = peerWindow;
            if ((flags & 0x10) != 0) HandleAcknowledgment(socket, acknowledgment);
            if (socket->State == NetworkSocketState.SynSent && (flags & 0x12) == 0x12)
            {
                if (acknowledgment != socket->SendSequence) return;
                socket->ReceiveSequence = sequence + 1; socket->State = NetworkSocketState.Established;
                Ipv6NetworkStack.SendTcpSegment(socket, 0x10, null, 0); return;
            }
            if (socket->State == NetworkSocketState.SynReceived && (flags & 0x10) != 0)
            {
                if (acknowledgment != socket->SendSequence) return;
                socket->State = NetworkSocketState.Established;
                NetworkSocket* listener = Get(socket->ListenParent);
                if (listener != null && listener->State == NetworkSocketState.Listening && listener->PendingAcceptHandle < 0)
                    listener->PendingAcceptHandle = index;
                else { Ipv6NetworkStack.SendTcpSegment(socket, 0x14, null, 0); ZeroSocket(socket); }
                return;
            }
            if (socket->State != NetworkSocketState.Established && socket->State != NetworkSocketState.FinWait) return;
            int acceptedPayload = 0;
            if (length > 0)
            {
                if (sequence == socket->ReceiveSequence)
                { acceptedPayload = QueueReceive(socket, payload, length); socket->ReceiveSequence += (uint)acceptedPayload; }
                Ipv6NetworkStack.SendTcpSegment(socket, 0x10, null, 0);
            }
            bool finInOrder = (flags & 0x01) != 0 &&
                sequence + (uint)length == socket->ReceiveSequence &&
                (length == 0 || acceptedPayload == length);
            if (finInOrder)
            {
                socket->ReceiveSequence++; Ipv6NetworkStack.SendTcpSegment(socket, 0x10, null, 0);
                if (socket->State == NetworkSocketState.FinWait)
                { socket->State = NetworkSocketState.Closed; socket->TimeWaitDeadline = Kernel.ClockTicks + 6000; }
                else socket->State = NetworkSocketState.CloseWait;
            }
            return;
        }
        if ((flags & 0x02) == 0 || (flags & 0x10) != 0) return;
        for (int index = 0; index < MaximumSockets; index++)
        {
            NetworkSocket* listener = (NetworkSocket*)((byte*)sockets + index * SocketStride);
            if (listener->Used == 0 || listener->Family != NetworkAddressFamily.IPv6 ||
                listener->Type != NetworkSocketType.Stream || listener->State != NetworkSocketState.Listening ||
                listener->LocalPort != destinationPort || listener->PendingAcceptHandle >= 0) continue;
            { byte* local = listener->LocalAddressV6; if (!Ipv6AddressUtility.IsZero(local) && !Ipv6AddressUtility.Equals(local, destinationAddress)) continue; }
            int childHandle = Open(NetworkSocketType.Stream, 6, NetworkAddressFamily.IPv6,
                listener->OwnerProcessId, (UserProcessPersonality)listener->OwnerPersonality);
            if (childHandle < 0) return;
            NetworkSocket* child = Get(childHandle);
            { byte* childLocal = child->LocalAddressV6; Ipv6AddressUtility.Copy(childLocal, destinationAddress); }
            { byte* childRemote = child->RemoteAddressV6; Ipv6AddressUtility.Copy(childRemote, sourceAddress); }
            child->LocalPort = destinationPort; child->RemotePort = sourcePort;
            child->ReceiveSequence = sequence + 1;
            child->SendSequence = (uint)(Kernel.ClockTicks ^ ((ulong)sourcePort << 16));
            if (child->SendSequence == 0) child->SendSequence = 1;
            child->ListenParent = index; child->State = NetworkSocketState.SynReceived;
            if (!Ipv6NetworkStack.SendTcpSegment(child, 0x12, null, 0, true)) ZeroSocket(child);
            return;
        }
    }
}
