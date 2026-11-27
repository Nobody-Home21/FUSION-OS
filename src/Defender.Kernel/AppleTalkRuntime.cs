using System;
using System.Runtime.InteropServices;

// EtherTalk Phase 2 transport for AF_APPLETALK applications. The runtime
// implements AARP address discovery/probing and extended DDP datagrams over
// Ethernet II, with bounded neighbor state and socket delivery.
internal static unsafe class AppleTalkRuntime
{
    internal const ushort EtherTypeDdp = 0x809B;
    internal const ushort EtherTypeAarp = 0x80F3;
    internal const int MaximumPayloadBytes = 586;

    private const int EthernetHeaderBytes = 14;
    private const int ExtendedDdpHeaderBytes = 13;
    private const int AarpPayloadBytes = 28;
    private const int MaximumNeighbors = 16;
    private const byte BroadcastNode = 255;

    [StructLayout(LayoutKind.Sequential)]
    private unsafe struct Neighbor
    {
        internal byte Used;
        internal byte Node;
        internal ushort Network;
        internal ulong LastSeen;
        internal fixed byte Mac[6];
        internal ushort Reserved;
    }

    private static Neighbor* s_neighbors;
    private static SpinLock s_guard;
    private static ushort s_network;
    private static byte s_node;
    private static byte s_initialized;

    internal static uint LocalAddress => ((uint)s_network << 8) | s_node;

    internal static bool Initialize()
    {
        EnsureStorage();
        byte* mac = stackalloc byte[6];
        if (!NetworkStack.CopyHardwareAddress(mac)) return false;
        uint hash = 2166136261U;
        for (int index = 0; index < 6; index++) hash = (hash ^ mac[index]) * 16777619U;
        s_network = 0;
        s_node = (byte)(1 + hash % 253U);
        s_initialized = 1;
        SendAarp(3, s_network, s_node, null, s_network, s_node); // probe
        return true;
    }

    internal static bool IsValidAddress(uint address, bool allowBroadcast)
    {
        ushort network = (ushort)(address >> 8);
        byte node = (byte)address;
        return (network != 0 || node != 0) && (allowBroadcast ? node != 0 : node > 0 && node < 254);
    }

    internal static bool SendDatagram(NetworkSocket* socket, uint destinationAddress,
        ushort destinationSocket, byte* payload, int length)
    {
        if (socket == null || socket->Family != NetworkAddressFamily.AppleTalk ||
            socket->Type != NetworkSocketType.Datagram || payload == null || length < 0 ||
            length > MaximumPayloadBytes || destinationSocket == 0 || destinationSocket > 255 ||
            !IsValidAddress(destinationAddress, true)) return false;
        if (s_initialized == 0 && !Initialize()) return false;

        ushort destinationNetwork = (ushort)(destinationAddress >> 8);
        byte destinationNode = (byte)destinationAddress;
        ushort sourceNetwork = (ushort)(socket->LocalAddress >> 8);
        byte sourceNode = (byte)socket->LocalAddress;
        if (sourceNode == 0)
        {
            sourceNetwork = s_network;
            sourceNode = s_node;
            socket->LocalAddress = LocalAddress;
        }
        byte* destinationMac = stackalloc byte[6];
        if (destinationNode == BroadcastNode || !Resolve(destinationNetwork, destinationNode, destinationMac))
        {
            destinationMac[0] = 0x09; destinationMac[1] = 0x00; destinationMac[2] = 0x07;
            destinationMac[3] = 0xFF; destinationMac[4] = 0xFF; destinationMac[5] = 0xFF;
            if (destinationNode != BroadcastNode)
                SendAarp(1, sourceNetwork, sourceNode, null, destinationNetwork, destinationNode);
        }

        byte* packet = stackalloc byte[ExtendedDdpHeaderBytes + MaximumPayloadBytes];
        int packetLength = ExtendedDdpHeaderBytes + length;
        ushort lengthAndHops = (ushort)(packetLength & 0x03FF);
        Write16(packet, lengthAndHops);
        Write16(packet + 2, 0); // checksum zero is permitted by DDP
        Write16(packet + 4, destinationNetwork);
        Write16(packet + 6, sourceNetwork);
        packet[8] = destinationNode;
        packet[9] = sourceNode;
        packet[10] = (byte)destinationSocket;
        packet[11] = (byte)socket->LocalPort;
        packet[12] = socket->Protocol == 0 ? (byte)1 : socket->Protocol;
        for (int index = 0; index < length; index++) packet[ExtendedDdpHeaderBytes + index] = payload[index];
        return NetworkStack.SendRawEthernet(destinationMac, EtherTypeDdp, packet, packetLength);
    }

    internal static void ProcessEthernet(ushort etherType, byte* frame, int length)
    {
        if (frame == null || length < EthernetHeaderBytes) return;
        if (s_initialized == 0) Initialize();
        if (etherType == EtherTypeAarp) ProcessAarp(frame, length);
        else if (etherType == EtherTypeDdp) ProcessDdp(frame, length);
    }

    private static void ProcessDdp(byte* frame, int length)
    {
        if (length < EthernetHeaderBytes + ExtendedDdpHeaderBytes) return;
        byte* ddp = frame + EthernetHeaderBytes;
        int declared = Read16(ddp) & 0x03FF;
        if (declared < ExtendedDdpHeaderBytes || declared > length - EthernetHeaderBytes) return;
        ushort destinationNetwork = Read16(ddp + 4);
        ushort sourceNetwork = Read16(ddp + 6);
        byte destinationNode = ddp[8];
        byte sourceNode = ddp[9];
        byte destinationSocket = ddp[10];
        byte sourceSocket = ddp[11];
        if (destinationSocket == 0 || sourceSocket == 0 || sourceNode == 0 ||
            (destinationNode != s_node && destinationNode != BroadcastNode) ||
            (destinationNetwork != 0 && s_network != 0 && destinationNetwork != s_network)) return;
        Learn(sourceNetwork, sourceNode, frame + 6);
        uint sourceAddress = ((uint)sourceNetwork << 8) | sourceNode;
        uint destinationAddress = ((uint)destinationNetwork << 8) | destinationNode;
        NetworkSocketManager.HandleAppleTalk(sourceAddress, sourceSocket, destinationAddress,
            destinationSocket, ddp + ExtendedDdpHeaderBytes, declared - ExtendedDdpHeaderBytes);
    }

    private static void ProcessAarp(byte* frame, int length)
    {
        if (length < EthernetHeaderBytes + AarpPayloadBytes) return;
        byte* aarp = frame + EthernetHeaderBytes;
        if (Read16(aarp) != 1 || Read16(aarp + 2) != EtherTypeDdp ||
            aarp[4] != 6 || aarp[5] != 4) return;
        ushort operation = Read16(aarp + 6);
        byte* sourceMac = aarp + 8;
        ushort sourceNetwork = Read16(aarp + 15);
        byte sourceNode = aarp[17];
        ushort targetNetwork = Read16(aarp + 25);
        byte targetNode = aarp[27];
        byte* localMac = stackalloc byte[6];
        if (!NetworkStack.CopyHardwareAddress(localMac)) return;
        bool localSource = MacEquals(sourceMac, localMac);
        if (!localSource && sourceNode != 0) Learn(sourceNetwork, sourceNode, sourceMac);
        if (!localSource && operation == 3 && sourceNetwork == s_network && sourceNode == s_node)
        {
            // Deterministic collision recovery. Re-probe a new valid node.
            s_node = s_node >= 253 ? (byte)1 : (byte)(s_node + 1);
            SendAarp(3, s_network, s_node, null, s_network, s_node);
            return;
        }
        if ((operation == 1 || operation == 3) && targetNetwork == s_network && targetNode == s_node)
            SendAarp(operation == 3 ? (ushort)4 : (ushort)2, s_network, s_node,
                sourceMac, sourceNetwork, sourceNode);
    }

    private static bool MacEquals(byte* left, byte* right)
    {
        if (left == null || right == null) return false;
        byte difference = 0;
        for (int index = 0; index < 6; index++) difference |= (byte)(left[index] ^ right[index]);
        return difference == 0;
    }

    private static bool SendAarp(ushort operation, ushort sourceNetwork, byte sourceNode,
        byte* targetMac, ushort targetNetwork, byte targetNode)
    {
        byte* destination = stackalloc byte[6];
        if (targetMac == null)
            for (int index = 0; index < 6; index++) destination[index] = 0xFF;
        else for (int index = 0; index < 6; index++) destination[index] = targetMac[index];
        byte* localMac = stackalloc byte[6];
        if (!NetworkStack.CopyHardwareAddress(localMac)) return false;
        byte* packet = stackalloc byte[AarpPayloadBytes];
        for (int index = 0; index < AarpPayloadBytes; index++) packet[index] = 0;
        Write16(packet, 1);
        Write16(packet + 2, EtherTypeDdp);
        packet[4] = 6; packet[5] = 4;
        Write16(packet + 6, operation);
        for (int index = 0; index < 6; index++) packet[8 + index] = localMac[index];
        packet[14] = 0; Write16(packet + 15, sourceNetwork); packet[17] = sourceNode;
        if (targetMac != null)
            for (int index = 0; index < 6; index++) packet[18 + index] = targetMac[index];
        packet[24] = 0; Write16(packet + 25, targetNetwork); packet[27] = targetNode;
        return NetworkStack.SendRawEthernet(destination, EtherTypeAarp, packet, AarpPayloadBytes);
    }

    private static bool Resolve(ushort network, byte node, byte* mac)
    {
        if (mac == null || s_neighbors == null) return false;
        s_guard.Enter();
        for (int index = 0; index < MaximumNeighbors; index++)
        {
            Neighbor* item = &s_neighbors[index];
            if (item->Used == 0 || item->Network != network || item->Node != node) continue;
            for (int byteIndex = 0; byteIndex < 6; byteIndex++) mac[byteIndex] = item->Mac[byteIndex];
            item->LastSeen = Kernel.ClockTicks;
            s_guard.Exit();
            return true;
        }
        s_guard.Exit();
        return false;
    }

    private static void Learn(ushort network, byte node, byte* mac)
    {
        if (node == 0 || node == BroadcastNode || mac == null) return;
        EnsureStorage();
        s_guard.Enter();
        int slot = -1;
        ulong oldest = ulong.MaxValue;
        for (int index = 0; index < MaximumNeighbors; index++)
        {
            Neighbor* item = &s_neighbors[index];
            if (item->Used != 0 && item->Network == network && item->Node == node) { slot = index; break; }
            if (item->Used == 0) { slot = index; break; }
            if (item->LastSeen < oldest) { oldest = item->LastSeen; slot = index; }
        }
        if (slot >= 0)
        {
            Neighbor* item = &s_neighbors[slot];
            *item = default;
            item->Used = 1;
            item->Network = network;
            item->Node = node;
            item->LastSeen = Kernel.ClockTicks;
            for (int index = 0; index < 6; index++) item->Mac[index] = mac[index];
        }
        s_guard.Exit();
    }

    private static void EnsureStorage()
    {
        if (s_neighbors != null) return;
        s_guard.Enter();
        if (s_neighbors == null)
        {
            s_neighbors = (Neighbor*)Kernel.AllocateKernelMemory(
                (nuint)(MaximumNeighbors * sizeof(Neighbor)), 16);
            if (s_neighbors != null)
                for (int index = 0; index < MaximumNeighbors; index++) s_neighbors[index] = default;
        }
        s_guard.Exit();
    }

    private static ushort Read16(byte* value) => (ushort)((value[0] << 8) | value[1]);
    private static void Write16(byte* value, ushort number)
    {
        value[0] = (byte)(number >> 8);
        value[1] = (byte)number;
    }
}
