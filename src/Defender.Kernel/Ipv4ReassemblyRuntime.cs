using System;

internal enum Ipv4ReassemblyStatus : byte
{
    Dropped,
    Pending,
    Complete
}

// RFC 791 IPv4 fragment reassembly with bounded memory, overlap conflict
// detection, timeout eviction, and an explicit packet lease. Payload bytes are
// tracked individually so duplicate fragments are accepted only when their
// contents agree; conflicting overlaps fail closed.
internal static unsafe class Ipv4ReassemblyRuntime
{
    private const int SlotCount = 8;
    private const int EthernetBytes = 14;
    private const int MaximumHeaderBytes = 60;
    private const int MaximumPacketBytes = 65535;
    private const int MaximumPayloadBytes = MaximumPacketBytes - 20;
    private const int PacketStride = EthernetBytes + MaximumHeaderBytes + MaximumPayloadBytes;
    private const int BitmapStride = (MaximumPayloadBytes + 7) / 8;
    private const ulong TimeoutTicks = 300;

    private struct Slot
    {
        internal byte State; // 0 free, 1 assembling, 2 leased to the caller
        internal byte Protocol;
        internal byte HeaderPresent;
        internal byte FinalPresent;
        internal ushort Identification;
        internal ushort HeaderLength;
        internal uint SourceAddress;
        internal uint DestinationAddress;
        internal int ReceivedBytes;
        internal int HighestPayloadEnd;
        internal int FinalPayloadLength;
        internal ulong LastTick;
        internal byte* Packet;
        internal byte* Bitmap;
    }

    private static Slot* s_slots;
    private static byte* s_packetPool;
    private static byte* s_bitmapPool;
    private static KernelMutex s_mutex;
    private static bool s_initialized;

    internal static bool Initialize()
    {
        if (s_initialized) return true;
        s_slots = (Slot*)Kernel.AllocateKernelMemory((nuint)(sizeof(Slot) * SlotCount), 16);
        s_packetPool = (byte*)Kernel.AllocateKernelMemory((nuint)(PacketStride * SlotCount), 16);
        s_bitmapPool = (byte*)Kernel.AllocateKernelMemory((nuint)(BitmapStride * SlotCount), 16);
        if (s_slots == null || s_packetPool == null || s_bitmapPool == null) return false;
        Zero((byte*)s_slots, sizeof(Slot) * SlotCount);
        Zero(s_packetPool, PacketStride * SlotCount);
        Zero(s_bitmapPool, BitmapStride * SlotCount);
        for (int i = 0; i < SlotCount; i++)
        {
            s_slots[i].Packet = s_packetPool + i * PacketStride;
            s_slots[i].Bitmap = s_bitmapPool + i * BitmapStride;
        }
        s_initialized = true;
        return true;
    }

    internal static Ipv4ReassemblyStatus Accept(byte* frame, int frameLength,
        out byte* completedFrame, out int completedLength)
    {
        completedFrame = null;
        completedLength = 0;
        if (!s_initialized && !Initialize()) return Ipv4ReassemblyStatus.Dropped;
        if (frame == null || frameLength < EthernetBytes + 20) return Ipv4ReassemblyStatus.Dropped;
        byte* ip = frame + EthernetBytes;
        int headerLength = (ip[0] & 0x0F) * 4;
        int totalLength = ReadNetwork16(ip + 2);
        if ((ip[0] >> 4) != 4 || headerLength < 20 || headerLength > MaximumHeaderBytes ||
            totalLength < headerLength || EthernetBytes + totalLength > frameLength)
            return Ipv4ReassemblyStatus.Dropped;

        ushort fragment = ReadNetwork16(ip + 6);
        int fragmentOffset = (fragment & 0x1FFF) * 8;
        bool moreFragments = (fragment & 0x2000) != 0;
        int payloadLength = totalLength - headerLength;
        if (payloadLength <= 0 || fragmentOffset < 0 || fragmentOffset > MaximumPayloadBytes - payloadLength)
            return Ipv4ReassemblyStatus.Dropped;
        // Every non-final fragment must carry an integral number of 8-byte units.
        if (moreFragments && (payloadLength & 7) != 0) return Ipv4ReassemblyStatus.Dropped;

        uint source = ReadNetwork32(ip + 12);
        uint destination = ReadNetwork32(ip + 16);
        ushort identification = ReadNetwork16(ip + 4);
        byte protocol = ip[9];
        ulong now = Kernel.ClockTicks;

        s_mutex.Acquire();
        Expire(now);
        Slot* slot = Find(source, destination, identification, protocol);
        if (slot == null)
        {
            slot = Allocate(now);
            if (slot == null) { s_mutex.Release(); return Ipv4ReassemblyStatus.Dropped; }
            slot->SourceAddress = source;
            slot->DestinationAddress = destination;
            slot->Identification = identification;
            slot->Protocol = protocol;
        }
        slot->LastTick = now;

        if (fragmentOffset == 0)
        {
            if (slot->HeaderPresent != 0 && slot->HeaderLength != headerLength)
            {
                Reset(slot); s_mutex.Release(); return Ipv4ReassemblyStatus.Dropped;
            }
            for (int i = 0; i < EthernetBytes; i++) slot->Packet[i] = frame[i];
            for (int i = 0; i < headerLength; i++) slot->Packet[EthernetBytes + i] = ip[i];
            slot->HeaderLength = (ushort)headerLength;
            slot->HeaderPresent = 1;
        }

        int fragmentEnd = fragmentOffset + payloadLength;
        if (slot->FinalPresent != 0 && fragmentEnd > slot->FinalPayloadLength)
        {
            Reset(slot); s_mutex.Release(); return Ipv4ReassemblyStatus.Dropped;
        }
        if (!moreFragments && slot->HighestPayloadEnd > fragmentEnd)
        {
            Reset(slot); s_mutex.Release(); return Ipv4ReassemblyStatus.Dropped;
        }

        byte* sourcePayload = ip + headerLength;
        byte* destinationPayload = slot->Packet + EthernetBytes + MaximumHeaderBytes + fragmentOffset;
        for (int i = 0; i < payloadLength; i++)
        {
            int absolute = fragmentOffset + i;
            byte mask = (byte)(1 << (absolute & 7));
            byte* map = slot->Bitmap + (absolute >> 3);
            if ((*map & mask) != 0)
            {
                if (destinationPayload[i] != sourcePayload[i])
                {
                    Reset(slot); s_mutex.Release(); return Ipv4ReassemblyStatus.Dropped;
                }
                continue;
            }
            destinationPayload[i] = sourcePayload[i];
            *map |= mask;
            slot->ReceivedBytes++;
        }
        if (fragmentEnd > slot->HighestPayloadEnd) slot->HighestPayloadEnd = fragmentEnd;

        if (!moreFragments)
        {
            int finalLength = fragmentOffset + payloadLength;
            if (slot->FinalPresent != 0 && slot->FinalPayloadLength != finalLength)
            {
                Reset(slot); s_mutex.Release(); return Ipv4ReassemblyStatus.Dropped;
            }
            slot->FinalPresent = 1;
            slot->FinalPayloadLength = finalLength;
        }

        if (slot->HeaderPresent == 0 || slot->FinalPresent == 0 ||
            slot->ReceivedBytes != slot->FinalPayloadLength)
        {
            s_mutex.Release();
            return Ipv4ReassemblyStatus.Pending;
        }

        int assembledTotal = slot->HeaderLength + slot->FinalPayloadLength;
        if (assembledTotal > MaximumPacketBytes)
        {
            Reset(slot); s_mutex.Release(); return Ipv4ReassemblyStatus.Dropped;
        }
        byte* assembledIp = slot->Packet + EthernetBytes;
        byte* stagedPayload = slot->Packet + EthernetBytes + MaximumHeaderBytes;
        byte* finalPayload = assembledIp + slot->HeaderLength;
        for (int i = 0; i < slot->FinalPayloadLength; i++) finalPayload[i] = stagedPayload[i];
        WriteNetwork16(assembledIp + 2, (ushort)assembledTotal);
        WriteNetwork16(assembledIp + 6, 0);
        WriteNetwork16(assembledIp + 10, 0);
        WriteNetwork16(assembledIp + 10, ComputeChecksum(assembledIp, slot->HeaderLength));
        completedFrame = slot->Packet;
        completedLength = EthernetBytes + assembledTotal;
        slot->State = 2;
        s_mutex.Release();
        return Ipv4ReassemblyStatus.Complete;
    }

    internal static void Release(byte* completedFrame)
    {
        if (!s_initialized || completedFrame == null) return;
        s_mutex.Acquire();
        for (int i = 0; i < SlotCount; i++)
        {
            Slot* slot = &s_slots[i];
            if (slot->State == 2 && slot->Packet == completedFrame) { Reset(slot); break; }
        }
        s_mutex.Release();
    }

    internal static void Tick()
    {
        if (!s_initialized) return;
        s_mutex.Acquire();
        Expire(Kernel.ClockTicks);
        s_mutex.Release();
    }

    private static Slot* Find(uint source, uint destination, ushort identification, byte protocol)
    {
        for (int i = 0; i < SlotCount; i++)
        {
            Slot* slot = &s_slots[i];
            if (slot->State == 1 && slot->SourceAddress == source &&
                slot->DestinationAddress == destination && slot->Identification == identification &&
                slot->Protocol == protocol) return slot;
        }
        return null;
    }

    private static Slot* Allocate(ulong now)
    {
        Slot* oldest = null;
        for (int i = 0; i < SlotCount; i++)
        {
            Slot* slot = &s_slots[i];
            if (slot->State == 0)
            {
                Reset(slot); slot->State = 1; slot->LastTick = now; return slot;
            }
            if (slot->State == 1 && (oldest == null || slot->LastTick < oldest->LastTick)) oldest = slot;
        }
        if (oldest == null) return null; // completed packets are leased and never evicted
        Reset(oldest); oldest->State = 1; oldest->LastTick = now; return oldest;
    }

    private static void Expire(ulong now)
    {
        for (int i = 0; i < SlotCount; i++)
        {
            Slot* slot = &s_slots[i];
            if (slot->State == 1 && now - slot->LastTick > TimeoutTicks) Reset(slot);
        }
    }

    private static void Reset(Slot* slot)
    {
        byte* packet = slot->Packet;
        byte* bitmap = slot->Bitmap;
        if (bitmap != null) Zero(bitmap, BitmapStride);
        *slot = default;
        slot->Packet = packet;
        slot->Bitmap = bitmap;
    }

    private static ushort ComputeChecksum(byte* data, int length)
    {
        uint sum = 0;
        int offset = 0;
        while (offset + 1 < length)
        {
            sum += (uint)((data[offset] << 8) | data[offset + 1]);
            offset += 2;
        }
        if (offset < length) sum += (uint)(data[offset] << 8);
        while ((sum >> 16) != 0) sum = (sum & 0xFFFF) + (sum >> 16);
        return (ushort)~sum;
    }

    private static ushort ReadNetwork16(byte* p) => (ushort)((p[0] << 8) | p[1]);
    private static uint ReadNetwork32(byte* p) =>
        ((uint)p[0] << 24) | ((uint)p[1] << 16) | ((uint)p[2] << 8) | p[3];
    private static void WriteNetwork16(byte* p, ushort value)
    { p[0] = (byte)(value >> 8); p[1] = (byte)value; }
    private static void Zero(byte* p, int length)
    { for (int i = 0; i < length; i++) p[i] = 0; }
}
