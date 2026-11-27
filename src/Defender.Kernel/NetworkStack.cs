using System;
using System.Runtime.InteropServices;

internal enum NetworkAddressFamily : byte
{
    IPv4 = 4,
    AppleTalk = 5,
    IPv6 = 6
}

internal enum NetworkSocketType : byte
{
    Datagram = 1,
    Stream = 2
}

internal enum NetworkSocketState : byte
{
    Free,
    Open,
    Bound,
    Listening,
    SynSent,
    SynReceived,
    Established,
    CloseWait,
    FinWait,
    Closed,
    Error
}

internal static class NetworkSocketLimits
{
    // This is the single receive-queue capacity invariant shared by the
    // socket layout, IPv4, IPv6, and userspace socket ABI. Keep it as an
    // integer constant so it remains valid in fixed-buffer declarations.
    internal const int MaximumSockets = 16;
    internal const int SocketStride = 69632;
    internal const int ReceiveBufferCapacity = 65536;
    internal const ushort MaximumAdvertisedReceiveWindow = 65535;
}

[StructLayout(LayoutKind.Sequential, Pack = 1)]
internal unsafe struct E1000ReceiveDescriptor
{
    internal ulong Address;
    internal ushort Length;
    internal ushort Checksum;
    internal byte Status;
    internal byte Errors;
    internal ushort Special;
}

[StructLayout(LayoutKind.Sequential, Pack = 1)]
internal unsafe struct E1000TransmitDescriptor
{
    internal ulong Address;
    internal ushort Length;
    internal byte ChecksumOffset;
    internal byte Command;
    internal byte Status;
    internal byte ChecksumStart;
    internal ushort Special;
}

[StructLayout(LayoutKind.Sequential)]
internal unsafe struct NetworkMacStorage
{
    internal fixed byte Bytes[6];
}

[StructLayout(LayoutKind.Sequential)]
internal unsafe struct NetworkPacketStorage
{
    internal fixed byte Bytes[2048];
}

[StructLayout(LayoutKind.Sequential)]
internal unsafe struct ArpCacheEntry
{
    internal uint Address;
    internal ulong LastUsedTick;
    internal byte Valid;
    internal fixed byte Mac[6];
    internal byte Reserved;
}

[StructLayout(LayoutKind.Sequential)]
internal unsafe struct ArpCacheStorage
{
    internal fixed byte Bytes[16 * 24];
}

[StructLayout(LayoutKind.Sequential)]
internal unsafe struct NetworkSocket
{
    internal byte Used;
    internal NetworkSocketType Type;
    internal NetworkSocketState State;
    internal byte Protocol;
    internal NetworkAddressFamily Family;
    internal byte OwnerPersonality;
    internal ushort ReservedIdentity;
    internal int OwnerProcessId;
    internal ushort LocalPort;
    internal ushort RemotePort;
    internal uint LocalAddress;
    internal uint RemoteAddress;
    internal uint SendSequence;
    internal uint ReceiveSequence;
    internal uint LastAcknowledged;
    internal uint SendUnacknowledged;
    internal uint PeerWindow;
    internal uint CongestionWindow;
    internal uint SlowStartThreshold;
    internal uint ReceiveLength;
    internal uint ReceiveOffset;
    internal uint LastReceiveAddress;
    internal ushort LastReceivePort;
    internal ushort MaximumSegmentSize;
    internal int ListenParent;
    internal int PendingAcceptHandle;
    internal int LastError;
    internal ulong LastTransmitTick;
    internal ulong RetransmitDeadline;
    internal ulong SmoothedRoundTrip;
    internal ulong RoundTripVariance;
    internal ulong TimeWaitDeadline;
    internal uint ReceiveTimeoutTicks;
    internal uint SendTimeoutTicks;
    internal uint PendingSequence;
    internal ushort PendingLength;
    internal byte PendingFlags;
    internal byte RetransmitCount;
    internal byte DuplicateAcknowledgments;
    internal byte ReservedTransport;
    internal fixed byte LocalAddressV6[16];
    internal fixed byte RemoteAddressV6[16];
    internal fixed byte LastReceiveAddressV6[16];
    internal fixed byte PendingBuffer[1460];
    internal fixed byte ReceiveBuffer[NetworkSocketLimits.ReceiveBufferCapacity];
}

[StructLayout(LayoutKind.Sequential)]
internal unsafe struct NetworkSocketStorage
{
    internal fixed byte Bytes[NetworkSocketLimits.MaximumSockets * NetworkSocketLimits.SocketStride];
}

internal static unsafe class E1000NetworkDevice
{
    private const ushort IntelVendorId = 0x8086;
    private const ushort E1000DeviceId = 0x100E;
    private const ushort E1000LegacyDeviceId = 0x100F;
    private const ushort E1000eDeviceId = 0x10D3;
    private const ushort E1000ePchDeviceId = 0x10EA;
    private const ushort E1000eI217DeviceId = 0x153A;
    private const int ReceiveDescriptorCount = 32;
    private const int TransmitDescriptorCount = 16;
    private const int BufferSize = 2048;
    private const int ReceiveBufferPages = (ReceiveDescriptorCount * BufferSize + 4095) / 4096;
    private const int TransmitBufferPages = (TransmitDescriptorCount * BufferSize + 4095) / 4096;

    private const uint RegisterControl = 0x0000;
    private const uint RegisterStatus = 0x0008;
    private const uint RegisterInterruptCauseRead = 0x00C0;
    private const uint RegisterInterruptMaskClear = 0x00D8;
    private const uint RegisterReceiveControl = 0x0100;
    private const uint RegisterTransmitControl = 0x0400;
    private const uint RegisterTransmitInterPacketGap = 0x0410;
    private const uint RegisterReceiveDescriptorBaseLow = 0x2800;
    private const uint RegisterReceiveDescriptorBaseHigh = 0x2804;
    private const uint RegisterReceiveDescriptorLength = 0x2808;
    private const uint RegisterReceiveDescriptorHead = 0x2810;
    private const uint RegisterReceiveDescriptorTail = 0x2818;
    private const uint RegisterTransmitDescriptorBaseLow = 0x3800;
    private const uint RegisterTransmitDescriptorBaseHigh = 0x3804;
    private const uint RegisterTransmitDescriptorLength = 0x3808;
    private const uint RegisterTransmitDescriptorHead = 0x3810;
    private const uint RegisterTransmitDescriptorTail = 0x3818;
    private const uint RegisterReceiveAddressLow = 0x5400;
    private const uint RegisterReceiveAddressHigh = 0x5404;

    private const uint ControlReset = 1U << 26;
    private const uint StatusLinkUp = 1U << 1;
    private const uint ReceiveControlEnable = 1U << 1;
    private const uint ReceiveControlMulticastPromiscuous = 1U << 4;
    private const uint ReceiveControlBroadcastAccept = 1U << 15;
    private const uint ReceiveControlStripCrc = 1U << 26;
    private const uint TransmitControlEnable = 1U << 1;
    private const uint TransmitControlPadShortPackets = 1U << 3;
    private const byte ReceiveStatusDescriptorDone = 1;
    private const byte TransmitStatusDescriptorDone = 1;
    private const byte TransmitCommandEndOfPacket = 1;
    private const byte TransmitCommandInsertFcs = 2;
    private const byte TransmitCommandReportStatus = 8;

    private static ulong s_mmioBase;
    private static E1000ReceiveDescriptor* s_receiveDescriptors;
    private static E1000TransmitDescriptor* s_transmitDescriptors;
    private static byte* s_receiveBuffers;
    private static byte* s_transmitBuffers;
    private static ulong s_receiveDescriptorPhysical;
    private static ulong s_transmitDescriptorPhysical;
    private static ulong s_receiveBufferPhysical;
    private static ulong s_transmitBufferPhysical;
    private static int s_receiveIndex;
    private static int s_transmitIndex;
    private static NetworkMacStorage s_macStorage;
    private static bool s_ready;
    private static byte s_acceptingRequests;
    private static uint s_inFlightRequests;
    private static SpinLock s_stateGuard;
    private static KernelMutex s_transmitMutex;

    internal static bool IsReady => s_ready;
    internal static bool LinkUp => s_ready && (ReadRegister(RegisterStatus) & StatusLinkUp) != 0;

    internal static void CopyMac(byte* destination)
    {
        if (destination == null) return;
        fixed (byte* mac = s_macStorage.Bytes)
            for (int index = 0; index < 6; index++) destination[index] = mac[index];
    }

    internal static bool Initialize()
    {
        if (s_ready) return true;
        PciDeviceCollection* devices = PlatformManager.PciDevices;
        if (devices == null) return false;
        for (int index = 0; index < devices->Count; index++)
        {
            PciDeviceDescriptor* descriptor = &devices->Devices[index];
            if (descriptor->VendorId == IntelVendorId && IsSupportedDevice(descriptor->DeviceId))
                return InitializeDescriptor(descriptor);
        }
        return false;
    }

    internal static bool Initialize(KernelDevice* device)
    {
        if (device == null || device->Pci.VendorId != IntelVendorId || !IsSupportedDevice(device->Pci.DeviceId))
            return false;
        return InitializeDescriptor(&device->Pci);
    }

    private static bool IsSupportedDevice(ushort deviceId)
    {
        return deviceId == E1000DeviceId || deviceId == E1000LegacyDeviceId ||
            deviceId == E1000eDeviceId || deviceId == E1000ePchDeviceId || deviceId == E1000eI217DeviceId;
    }

    private static bool InitializeDescriptor(PciDeviceDescriptor* selected)
    {
        if (s_ready) return true;
        s_ready = false;
        ReleaseResources();
        s_mmioBase = 0;
        if (selected == null) return false;
        if (selected->Address.Segment != 0) return false;
        for (int bar = 0; bar < 6; bar++)
        {
            byte type = selected->BarTypes[bar];
            ulong physicalAddress = selected->Bars[bar];
            if ((type != 2 && type != 3) || physicalAddress == 0) continue;
            if (!Kernel.TryMapPhysicalMmio(physicalAddress, 0x20000UL, out ulong mappedAddress))
            {
                Kernel.ConsoleWrite("[NET] Could not map E1000 BAR physical=0x");
                Kernel.ConsoleWriteHex(physicalAddress);
                Kernel.ConsoleWriteLine("");
                Kernel.WriteMmioMappingFailureToConsole();
                continue;
            }
            s_mmioBase = mappedAddress;
            Kernel.ConsoleWrite("[NET] E1000 BAR physical=0x");
            Kernel.ConsoleWriteHex(physicalAddress);
            Kernel.ConsoleWrite(" virtual=0x");
            Kernel.ConsoleWriteHex(mappedAddress);
            Kernel.ConsoleWriteLine("");
            break;
        }
        if (s_mmioBase == 0) return false;
        if (!EnablePciMemoryAndBusMaster(selected->Address)) return false;

        WriteRegister(RegisterInterruptMaskClear, 0xFFFFFFFFU);
        WriteRegister(RegisterControl, ReadRegister(RegisterControl) | ControlReset);
        for (int spin = 0; spin < 1000000; spin++)
        {
            if ((ReadRegister(RegisterControl) & ControlReset) == 0) break;
            if ((spin & 0x3FFFF) == 0 && spin != 0) Kernel.ReportBootHeartbeat();
            if (SpinLock.CpuPauseThunk != null) SpinLock.CpuPauseThunk();
        }
        WriteRegister(RegisterInterruptMaskClear, 0xFFFFFFFFU);
        _ = ReadRegister(RegisterInterruptCauseRead);

        if (!AllocateRings()) return false;
        ReadMacAddress();
        ProgramReceiveRing();
        ProgramTransmitRing();
        s_stateGuard.Enter();
        s_inFlightRequests = 0;
        s_acceptingRequests = 1;
        s_ready = true;
        s_stateGuard.Exit();
        return true;
    }

    internal static void Shutdown()
    {
        if (s_mmioBase != 0)
        {
            WriteRegister(RegisterInterruptMaskClear, 0xFFFFFFFFU);
            WriteRegister(RegisterReceiveControl, 0);
            WriteRegister(RegisterTransmitControl, 0);
        }
        s_stateGuard.Enter();
        s_acceptingRequests = 0;
        s_ready = false;
        s_stateGuard.Exit();
        ReleaseResources();
    }

    internal static bool BeginQuiesce(ulong maximumTicks)
    {
        s_stateGuard.Enter();
        if (!s_ready)
        {
            s_stateGuard.Exit();
            return true;
        }
        s_acceptingRequests = 0;
        s_stateGuard.Exit();
        ulong deadline = Kernel.ClockTicks + maximumTicks;
        while (true)
        {
            s_stateGuard.Enter();
            uint active = s_inFlightRequests;
            s_stateGuard.Exit();
            if (active == 0) return true;
            if (Kernel.ClockTicks >= deadline)
            {
                s_stateGuard.Enter();
                if (s_ready) s_acceptingRequests = 1;
                s_stateGuard.Exit();
                return false;
            }
            Kernel.YieldKernelThread();
        }
    }

    internal static void ResumeIo()
    {
        s_stateGuard.Enter();
        if (s_ready) s_acceptingRequests = 1;
        s_stateGuard.Exit();
    }

    internal static uint InFlightRequests
    {
        get
        {
            s_stateGuard.Enter();
            uint value = s_inFlightRequests;
            s_stateGuard.Exit();
            return value;
        }
    }

    private static bool BeginRequest()
    {
        s_stateGuard.Enter();
        bool accepted = s_ready && s_acceptingRequests != 0;
        if (accepted) s_inFlightRequests++;
        s_stateGuard.Exit();
        return accepted;
    }

    private static void EndRequest()
    {
        s_stateGuard.Enter();
        if (s_inFlightRequests != 0) s_inFlightRequests--;
        s_stateGuard.Exit();
    }

    private static void ReleaseResources()
    {
        if (s_receiveDescriptorPhysical != 0) DmaAllocator.FreePages(s_receiveDescriptorPhysical, 1);
        if (s_transmitDescriptorPhysical != 0) DmaAllocator.FreePages(s_transmitDescriptorPhysical, 1);
        if (s_receiveBufferPhysical != 0) DmaAllocator.FreePages(s_receiveBufferPhysical, ReceiveBufferPages);
        if (s_transmitBufferPhysical != 0) DmaAllocator.FreePages(s_transmitBufferPhysical, TransmitBufferPages);
        s_receiveDescriptors = null;
        s_transmitDescriptors = null;
        s_receiveBuffers = null;
        s_transmitBuffers = null;
        s_receiveDescriptorPhysical = 0;
        s_transmitDescriptorPhysical = 0;
        s_receiveBufferPhysical = 0;
        s_transmitBufferPhysical = 0;
        s_receiveIndex = 0;
        s_transmitIndex = 0;
    }

    internal static bool Send(byte* frame, int length)
    {
        if (frame == null || length < 14 || length > BufferSize || !BeginRequest()) return false;
        bool result = SendCore(frame, length);
        EndRequest();
        return result;
    }

    private static bool SendCore(byte* frame, int length)
    {
        s_transmitMutex.Acquire();
        int index = s_transmitIndex;
        E1000TransmitDescriptor* descriptor = &s_transmitDescriptors[index];
        int guard = 1000000;
        while ((descriptor->Status & TransmitStatusDescriptorDone) == 0 && guard-- > 0)
        {
            if ((guard & 0x3FFFF) == 0) Kernel.ReportBootHeartbeat();
            if (SpinLock.CpuPauseThunk != null) SpinLock.CpuPauseThunk();
        }
        if (guard <= 0)
        {
            s_transmitMutex.Release();
            return false;
        }

        byte* target = s_transmitBuffers + index * BufferSize;
        for (int byteIndex = 0; byteIndex < length; byteIndex++) target[byteIndex] = frame[byteIndex];
        descriptor->Length = (ushort)length;
        descriptor->ChecksumOffset = 0;
        descriptor->ChecksumStart = 0;
        descriptor->Special = 0;
        descriptor->Command = TransmitCommandEndOfPacket |
            TransmitCommandInsertFcs | TransmitCommandReportStatus;
        descriptor->Status = 0;
        MemoryBarrier();
        s_transmitIndex = (index + 1) % TransmitDescriptorCount;
        WriteRegister(RegisterTransmitDescriptorTail, (uint)s_transmitIndex);

        guard = 1000000;
        while ((descriptor->Status & TransmitStatusDescriptorDone) == 0 && guard-- > 0)
        {
            if ((guard & 0x3FFFF) == 0) Kernel.ReportBootHeartbeat();
            NetworkStack.PollReceiveOnly();
            if (SpinLock.CpuPauseThunk != null) SpinLock.CpuPauseThunk();
        }
        bool completed = (descriptor->Status & TransmitStatusDescriptorDone) != 0;
        s_transmitMutex.Release();
        return completed;
    }

    internal static bool TryReceive(byte* destination, int capacity, out int length)
    {
        length = 0;
        if (destination == null || capacity <= 0 || !BeginRequest()) return false;
        bool result = TryReceiveCore(destination, capacity, out length);
        EndRequest();
        return result;
    }

    private static bool TryReceiveCore(byte* destination, int capacity, out int length)
    {
        length = 0;
        E1000ReceiveDescriptor* descriptor = &s_receiveDescriptors[s_receiveIndex];
        if ((descriptor->Status & ReceiveStatusDescriptorDone) == 0) return false;
        int received = descriptor->Length;
        if (received > capacity) received = capacity;
        if (received > 0 && descriptor->Errors == 0)
        {
            byte* source = s_receiveBuffers + s_receiveIndex * BufferSize;
            for (int index = 0; index < received; index++) destination[index] = source[index];
            length = received;
        }
        descriptor->Status = 0;
        descriptor->Errors = 0;
        descriptor->Length = 0;
        MemoryBarrier();
        WriteRegister(RegisterReceiveDescriptorTail, (uint)s_receiveIndex);
        s_receiveIndex = (s_receiveIndex + 1) % ReceiveDescriptorCount;
        return length > 0;
    }

    private static bool AllocateRings()
    {
        s_receiveDescriptors = (E1000ReceiveDescriptor*)DmaAllocator.AllocatePages(1,
            out s_receiveDescriptorPhysical);
        s_transmitDescriptors = (E1000TransmitDescriptor*)DmaAllocator.AllocatePages(1,
            out s_transmitDescriptorPhysical);
        s_receiveBuffers = (byte*)DmaAllocator.AllocatePages(
            ReceiveBufferPages, out s_receiveBufferPhysical);
        s_transmitBuffers = (byte*)DmaAllocator.AllocatePages(
            TransmitBufferPages, out s_transmitBufferPhysical);
        if (s_receiveDescriptors == null || s_transmitDescriptors == null ||
            s_receiveBuffers == null || s_transmitBuffers == null)
        {
            ReleaseResources();
            return false;
        }

        for (int index = 0; index < ReceiveDescriptorCount; index++)
        {
            E1000ReceiveDescriptor* descriptor = &s_receiveDescriptors[index];
            descriptor->Address = s_receiveBufferPhysical + (ulong)(index * BufferSize);
            descriptor->Length = 0;
            descriptor->Checksum = 0;
            descriptor->Status = 0;
            descriptor->Errors = 0;
            descriptor->Special = 0;
        }
        for (int index = 0; index < TransmitDescriptorCount; index++)
        {
            E1000TransmitDescriptor* descriptor = &s_transmitDescriptors[index];
            descriptor->Address = s_transmitBufferPhysical + (ulong)(index * BufferSize);
            descriptor->Length = 0;
            descriptor->ChecksumOffset = 0;
            descriptor->Command = 0;
            descriptor->Status = TransmitStatusDescriptorDone;
            descriptor->ChecksumStart = 0;
            descriptor->Special = 0;
        }
        s_receiveIndex = 0;
        s_transmitIndex = 0;
        return true;
    }

    private static void ProgramReceiveRing()
    {
        WriteRegister(RegisterReceiveDescriptorBaseLow, (uint)s_receiveDescriptorPhysical);
        WriteRegister(RegisterReceiveDescriptorBaseHigh, (uint)(s_receiveDescriptorPhysical >> 32));
        WriteRegister(RegisterReceiveDescriptorLength,
            (uint)(ReceiveDescriptorCount * sizeof(E1000ReceiveDescriptor)));
        WriteRegister(RegisterReceiveDescriptorHead, 0);
        WriteRegister(RegisterReceiveDescriptorTail, ReceiveDescriptorCount - 1);
        WriteRegister(RegisterReceiveControl,
            ReceiveControlEnable | ReceiveControlMulticastPromiscuous |
            ReceiveControlBroadcastAccept | ReceiveControlStripCrc);
    }

    private static void ProgramTransmitRing()
    {
        WriteRegister(RegisterTransmitDescriptorBaseLow, (uint)s_transmitDescriptorPhysical);
        WriteRegister(RegisterTransmitDescriptorBaseHigh, (uint)(s_transmitDescriptorPhysical >> 32));
        WriteRegister(RegisterTransmitDescriptorLength,
            (uint)(TransmitDescriptorCount * sizeof(E1000TransmitDescriptor)));
        WriteRegister(RegisterTransmitDescriptorHead, 0);
        WriteRegister(RegisterTransmitDescriptorTail, 0);
        WriteRegister(RegisterTransmitControl,
            TransmitControlEnable | TransmitControlPadShortPackets | (15U << 4) | (64U << 12));
        WriteRegister(RegisterTransmitInterPacketGap, 10U | (8U << 10) | (6U << 20));
    }

    private static void ReadMacAddress()
    {
        uint low = ReadRegister(RegisterReceiveAddressLow);
        uint high = ReadRegister(RegisterReceiveAddressHigh);
        fixed (byte* mac = s_macStorage.Bytes)
        {
            mac[0] = (byte)low;
            mac[1] = (byte)(low >> 8);
            mac[2] = (byte)(low >> 16);
            mac[3] = (byte)(low >> 24);
            mac[4] = (byte)high;
            mac[5] = (byte)(high >> 8);
            bool empty = true;
            for (int index = 0; index < 6; index++) if (mac[index] != 0) empty = false;
            if (empty)
            {
                mac[0] = 0x52; mac[1] = 0x54; mac[2] = 0x00;
                mac[3] = 0x12; mac[4] = 0x34; mac[5] = 0x56;
                uint fallbackLow = (uint)(mac[0] | mac[1] << 8 | mac[2] << 16 | mac[3] << 24);
                uint fallbackHigh = (uint)(mac[4] | mac[5] << 8) | 0x80000000U;
                WriteRegister(RegisterReceiveAddressLow, fallbackLow);
                WriteRegister(RegisterReceiveAddressHigh, fallbackHigh);
            }
        }
    }

    private static bool EnablePciMemoryAndBusMaster(PciAddress address)
    {
        uint configurationAddress = 0x80000000U |
            ((uint)address.Bus << 16) |
            ((uint)address.Device << 11) |
            ((uint)address.Function << 8) | 0x04U;
        Kernel.PortOut32(0xCF8, configurationAddress);
        uint command = Kernel.PortIn32(0xCFC);
        command |= 0x00000006U;
        Kernel.PortOut32(0xCF8, configurationAddress);
        Kernel.PortOut32(0xCFC, command);
        Kernel.PortOut32(0xCF8, configurationAddress);
        return (Kernel.PortIn32(0xCFC) & 0x00000006U) == 0x00000006U;
    }

    private static uint ReadRegister(uint offset) => *(uint*)(s_mmioBase + offset);
    private static void WriteRegister(uint offset, uint value)
    {
        *(uint*)(s_mmioBase + offset) = value;
        _ = *(uint*)(s_mmioBase + offset);
    }

    private static void MemoryBarrier()
    {
        if (SpinLock.CpuPauseThunk != null) SpinLock.CpuPauseThunk();
    }
}

internal static unsafe partial class NetworkSocketManager
{
    private const int MaximumSockets = NetworkSocketLimits.MaximumSockets;
    private const int SocketStride = NetworkSocketLimits.SocketStride;
    private static NetworkSocketStorage s_storage;
    private static ushort s_nextEphemeralPort = 49152;
    private static KernelMutex s_mutex;

    internal static int Open(NetworkSocketType type, byte protocol,
        NetworkAddressFamily family = NetworkAddressFamily.IPv4, int ownerProcessId = 0,
        UserProcessPersonality ownerPersonality = UserProcessPersonality.Defender)
    {
        if (sizeof(NetworkSocket) > SocketStride) return -12;
        if (family != NetworkAddressFamily.IPv4 && family != NetworkAddressFamily.IPv6 &&
            family != NetworkAddressFamily.AppleTalk) return -97;
        if (family == NetworkAddressFamily.AppleTalk && type != NetworkSocketType.Datagram) return -94;
        s_mutex.Acquire();
        NetworkSocket* sockets = Sockets();
        for (int index = 0; index < MaximumSockets; index++)
        {
            NetworkSocket* socket = (NetworkSocket*)((byte*)sockets + index * SocketStride);
            if (socket->Used != 0) continue;
            ZeroSocket(socket);
            socket->Used = 1;
            socket->Type = type;
            socket->Protocol = protocol;
            socket->Family = family;
            socket->OwnerProcessId = ownerProcessId;
            socket->OwnerPersonality = (byte)ownerPersonality;
            socket->ReservedIdentity = 1;
            socket->State = NetworkSocketState.Open;
            socket->LocalPort = family == NetworkAddressFamily.AppleTalk
                ? (ushort)(128 + (NextEphemeralPort() % 127)) : NextEphemeralPort();
            socket->LocalAddress = family == NetworkAddressFamily.AppleTalk ? AppleTalkRuntime.LocalAddress : 0;
            socket->MaximumSegmentSize = family == NetworkAddressFamily.AppleTalk
                ? (ushort)AppleTalkRuntime.MaximumPayloadBytes :
                family == NetworkAddressFamily.IPv6 ? (ushort)1340 : (ushort)1360;
            socket->PeerWindow = 32768;
            socket->CongestionWindow = (uint)(socket->MaximumSegmentSize * 2);
            socket->SlowStartThreshold = 65535;
            socket->SmoothedRoundTrip = 100;
            socket->RoundTripVariance = 50;
            socket->ReceiveTimeoutTicks = 1500;
            socket->SendTimeoutTicks = 1500;
            socket->ListenParent = -1;
            socket->PendingAcceptHandle = -1;
            s_mutex.Release();
            return index;
        }
        s_mutex.Release();
        return -24;
    }

    internal static bool AddReference(int handle)
    {
        NetworkSocket* socket = Get(handle);
        if (socket == null || socket->ReservedIdentity == ushort.MaxValue) return false;
        socket->ReservedIdentity++;
        return true;
    }

    internal static bool Close(int handle)
    {
        NetworkSocket* socket = Get(handle);
        if (socket == null || socket->ReservedIdentity == 0) return false;
        socket->ReservedIdentity--;
        if (socket->ReservedIdentity != 0) return true;
        if (socket->State == NetworkSocketState.Listening && socket->PendingAcceptHandle >= 0)
        {
            int pending = socket->PendingAcceptHandle;
            socket->PendingAcceptHandle = -1;
            Close(pending);
        }
        if (socket->Type == NetworkSocketType.Stream &&
            (socket->State == NetworkSocketState.Established || socket->State == NetworkSocketState.CloseWait))
        {
            bool sent = socket->Family == NetworkAddressFamily.IPv6
                ? Ipv6NetworkStack.SendTcpSegment(socket, 0x11, null, 0, true)
                : NetworkStack.SendTcpSegment(socket, 0x11, null, 0, true);
            if (sent)
            {
                socket->State = NetworkSocketState.FinWait;
                return true;
            }
        }
        ZeroSocket(socket);
        return true;
    }

    internal static bool Bind(int handle, uint address, ushort port)
    {
        NetworkSocket* socket = Get(handle);
        if (socket == null || socket->Family != NetworkAddressFamily.IPv4) return false;
        if (port == 0) port = NextEphemeralPort();
        NetworkSocket* sockets = Sockets();
        for (int index = 0; index < MaximumSockets; index++)
        {
            NetworkSocket* other = (NetworkSocket*)((byte*)sockets + index * SocketStride);
            if (other == socket || other->Used == 0) continue;
            if (other->LocalPort == port && (other->LocalAddress == 0 || address == 0 || other->LocalAddress == address))
                return false;
        }
        socket->LocalAddress = address;
        socket->LocalPort = port;
        socket->State = NetworkSocketState.Bound;
        return true;
    }

    internal static bool BindAppleTalk(int handle, uint address, ushort port)
    {
        NetworkSocket* socket = Get(handle);
        if (socket == null || socket->Family != NetworkAddressFamily.AppleTalk ||
            socket->Type != NetworkSocketType.Datagram || port > 255) return false;
        if (address == 0) address = AppleTalkRuntime.LocalAddress;
        if (!AppleTalkRuntime.IsValidAddress(address, false)) return false;
        if (port == 0) port = (ushort)(128 + (NextEphemeralPort() % 127));
        NetworkSocket* sockets = Sockets();
        for (int index = 0; index < MaximumSockets; index++)
        {
            NetworkSocket* other = (NetworkSocket*)((byte*)sockets + index * SocketStride);
            if (other == socket || other->Used == 0 || other->Family != NetworkAddressFamily.AppleTalk) continue;
            if (other->LocalPort == port && (other->LocalAddress == address ||
                other->LocalAddress == 0 || address == 0)) return false;
        }
        socket->LocalAddress = address;
        socket->LocalPort = port;
        socket->State = NetworkSocketState.Bound;
        return true;
    }

    internal static bool ConnectAppleTalk(int handle, uint address, ushort port)
    {
        NetworkSocket* socket = Get(handle);
        if (socket == null || socket->Family != NetworkAddressFamily.AppleTalk ||
            socket->Type != NetworkSocketType.Datagram || port == 0 || port > 255 ||
            !AppleTalkRuntime.IsValidAddress(address, true)) return false;
        if (socket->LocalAddress == 0) socket->LocalAddress = AppleTalkRuntime.LocalAddress;
        socket->RemoteAddress = address;
        socket->RemotePort = port;
        socket->State = NetworkSocketState.Established;
        return true;
    }

    internal static bool Listen(int handle, int backlog)
    {
        NetworkSocket* socket = Get(handle);
        if (socket == null || socket->Type != NetworkSocketType.Stream || backlog < 0) return false;
        if (socket->State != NetworkSocketState.Open && socket->State != NetworkSocketState.Bound) return false;
        socket->State = NetworkSocketState.Listening;
        socket->PendingAcceptHandle = -1;
        return true;
    }

    internal static int Accept(int handle, uint timeoutTicks)
    {
        NetworkSocket* listener = Get(handle);
        if (listener == null || listener->State != NetworkSocketState.Listening) return -22;
        ulong deadline = Kernel.ClockTicks + timeoutTicks;
        while (true)
        {
            int childHandle = listener->PendingAcceptHandle;
            if (childHandle >= 0)
            {
                listener->PendingAcceptHandle = -1;
                NetworkSocket* child = Get(childHandle);
                if (child != null && child->State == NetworkSocketState.Established) return childHandle;
            }
            if (timeoutTicks == 0 || Kernel.ClockTicks >= deadline) return -11;
            NetworkStack.Poll();
            Kernel.WaitForInterrupt();
        }
    }

    internal static bool GetPeer(int handle, out uint address, out ushort port)
    {
        address = 0;
        port = 0;
        NetworkSocket* socket = Get(handle);
        if (socket == null || (socket->Family != NetworkAddressFamily.IPv4 &&
            socket->Family != NetworkAddressFamily.AppleTalk) ||
            socket->RemoteAddress == 0 || socket->RemotePort == 0) return false;
        address = socket->RemoteAddress;
        port = socket->RemotePort;
        return true;
    }

    internal static NetworkAddressFamily GetFamily(int handle)
    {
        NetworkSocket* socket = Get(handle);
        return socket == null ? (NetworkAddressFamily)0 : socket->Family;
    }

    internal static bool Connect(int handle, uint address, ushort port, uint timeoutTicks)
    {
        NetworkSocket* socket = Get(handle);
        if (socket == null || socket->Family != NetworkAddressFamily.IPv4 ||
            address == 0 || port == 0 || !NetworkStack.IsConfigured) return false;
        socket->RemoteAddress = address;
        socket->RemotePort = port;
        socket->LocalAddress = NetworkStack.Address;
        if (socket->Type == NetworkSocketType.Datagram)
        {
            socket->State = NetworkSocketState.Established;
            return true;
        }
        socket->SendSequence = (uint)(Kernel.ClockTicks ^ ((ulong)socket->LocalPort << 16) ^ address);
        if (socket->SendSequence == 0) socket->SendSequence = 1;
        socket->ReceiveSequence = 0;
        socket->State = NetworkSocketState.SynSent;
        if (!NetworkStack.SendTcpSegment(socket, 0x02, null, 0, true))
        {
            socket->State = NetworkSocketState.Error;
            return false;
        }
        ulong deadline = Kernel.ClockTicks + (timeoutTicks == 0 ? 300UL : timeoutTicks);
        while (Kernel.ClockTicks < deadline)
        {
            NetworkStack.Poll();
            if (socket->State == NetworkSocketState.Established) return true;
            if (socket->State == NetworkSocketState.Error) return false;
            Kernel.WaitForInterrupt();
        }
        socket->LastError = -110;
        socket->State = NetworkSocketState.Error;
        return false;
    }

    internal static int Send(int handle, byte* data, int length)
    {
        NetworkSocket* socket = Get(handle);
        if (socket == null || data == null || length < 0 || length > 1400) return -22;
        if (socket->State != NetworkSocketState.Established) return -107;
        if (socket->Type == NetworkSocketType.Datagram)
        {
            if (socket->Family == NetworkAddressFamily.AppleTalk)
                return AppleTalkRuntime.SendDatagram(socket, socket->RemoteAddress,
                    socket->RemotePort, data, length) ? length : -5;
            if (socket->Family == NetworkAddressFamily.IPv6)
                return Ipv6NetworkStack.SendUdpForSocket(socket, data, length) ? length : -5;
            return NetworkStack.SendUdpForSocket(socket, socket->RemoteAddress,
                socket->RemotePort, data, length) ? length : -5;
        }
        if (length > socket->MaximumSegmentSize) return -90;
        if (socket->PendingLength != 0 || socket->PendingFlags != 0) return -11;
        bool sent = socket->Family == NetworkAddressFamily.IPv6
            ? Ipv6NetworkStack.SendTcpSegment(socket, 0x18, data, length, true)
            : NetworkStack.SendTcpSegment(socket, 0x18, data, length, true);
        return sent ? length : -5;
    }

    internal static int SendBlocking(int handle, byte* data, int length, uint timeoutTicks)
    {
        NetworkSocket* socket = Get(handle);
        if (socket == null || data == null || length < 0) return -22;
        if (socket->Type == NetworkSocketType.Datagram) return Send(handle, data, length);
        if (length > socket->MaximumSegmentSize) return -90;
        ulong deadline = Kernel.ClockTicks + (timeoutTicks == 0 ? socket->SendTimeoutTicks : timeoutTicks);
        while (socket->PendingLength != 0 || socket->PendingFlags != 0)
        {
            if (socket->State == NetworkSocketState.Error) return socket->LastError != 0 ? socket->LastError : -5;
            if (socket->State != NetworkSocketState.Established) return -107;
            if (Kernel.ClockTicks >= deadline)
            {
                socket->LastError = -110;
                return -110;
            }
            NetworkStack.Poll();
            Kernel.WaitForInterrupt();
        }
        return Send(handle, data, length);
    }

    internal static uint GetReceiveTimeout(int handle)
    {
        NetworkSocket* socket = Get(handle);
        return socket == null ? 0U : socket->ReceiveTimeoutTicks;
    }

    internal static uint GetSendTimeout(int handle)
    {
        NetworkSocket* socket = Get(handle);
        return socket == null ? 0U : socket->SendTimeoutTicks;
    }

    internal static bool SetTimeout(int handle, bool receive, uint ticks)
    {
        NetworkSocket* socket = Get(handle);
        if (socket == null) return false;
        if (receive) socket->ReceiveTimeoutTicks = ticks;
        else socket->SendTimeoutTicks = ticks;
        return true;
    }

    internal static ushort GetMaximumSegmentSize(int handle)
    {
        NetworkSocket* socket = Get(handle);
        return socket == null ? (ushort)0 : socket->MaximumSegmentSize;
    }

    internal static uint GetUnreadReceiveBytes(NetworkSocket* socket)
    {
        if (socket == null) return 0;
        uint length = socket->ReceiveLength;
        uint offset = socket->ReceiveOffset;
        if (offset >= length) return 0;
        uint unread = length - offset;
        uint capacity = (uint)NetworkSocketLimits.ReceiveBufferCapacity;
        return unread > capacity ? capacity : unread;
    }

    internal static ushort GetAdvertisedReceiveWindow(NetworkSocket* socket)
    {
        uint capacity = (uint)NetworkSocketLimits.ReceiveBufferCapacity;
        uint unread = GetUnreadReceiveBytes(socket);
        uint available = capacity - unread;
        return available > NetworkSocketLimits.MaximumAdvertisedReceiveWindow
            ? NetworkSocketLimits.MaximumAdvertisedReceiveWindow
            : (ushort)available;
    }

    private static void NormalizeReceiveQueue(NetworkSocket* socket)
    {
        if (socket == null) return;
        uint capacity = (uint)NetworkSocketLimits.ReceiveBufferCapacity;
        if (socket->ReceiveLength > capacity) socket->ReceiveLength = capacity;
        if (socket->ReceiveOffset > socket->ReceiveLength) socket->ReceiveOffset = socket->ReceiveLength;
    }

    internal static int SendTo(int handle, uint address, ushort port, byte* data, int length)
    {
        NetworkSocket* socket = Get(handle);
        if (socket == null || socket->Type != NetworkSocketType.Datagram || data == null ||
            length < 0 || address == 0 || port == 0) return -22;
        if (socket->Family == NetworkAddressFamily.AppleTalk)
        {
            if (length > AppleTalkRuntime.MaximumPayloadBytes || port > 255) return -90;
            return AppleTalkRuntime.SendDatagram(socket, address, port, data, length) ? length : -5;
        }
        if (socket->Family != NetworkAddressFamily.IPv4 || length > 1400) return -22;
        return NetworkStack.SendUdpForSocket(socket, address, port, data, length) ? length : -5;
    }

    internal static int Receive(int handle, byte* destination, int capacity, uint timeoutTicks)
    {
        NetworkSocket* socket = Get(handle);
        if (socket == null || destination == null || capacity < 0) return -22;
        ulong deadline = Kernel.ClockTicks + timeoutTicks;
        while (true)
        {
            NormalizeReceiveQueue(socket);
            uint available = GetUnreadReceiveBytes(socket);
            if (available > 0)
            {
                ushort advertisedBefore = GetAdvertisedReceiveWindow(socket);
                int take = available > (uint)capacity ? capacity : (int)available;
                byte* buffer = socket->ReceiveBuffer;
                for (int index = 0; index < take; index++) destination[index] = buffer[socket->ReceiveOffset + index];
                socket->ReceiveOffset += (uint)take;
                if (socket->Type == NetworkSocketType.Datagram || socket->ReceiveOffset >= socket->ReceiveLength)
                {
                    // Datagram reads are message-oriented. A short receive truncates
                    // and discards the unread tail instead of merging it with the
                    // next packet or reporting the wrong peer endpoint.
                    socket->ReceiveOffset = 0;
                    socket->ReceiveLength = 0;
                }
                if (socket->Type == NetworkSocketType.Stream)
                {
                    ushort advertisedAfter = GetAdvertisedReceiveWindow(socket);
                    // Re-open a zero/small receive window promptly after userspace
                    // consumes data. Without this update a peer can remain paused
                    // indefinitely even though the application drained the queue.
                    if (advertisedBefore == 0 || advertisedAfter - advertisedBefore >= socket->MaximumSegmentSize)
                    {
                        if (socket->Family == NetworkAddressFamily.IPv6)
                            Ipv6NetworkStack.SendTcpSegment(socket, 0x10, null, 0);
                        else
                            NetworkStack.SendTcpSegment(socket, 0x10, null, 0);
                    }
                }
                return take;
            }
            if (socket->Type == NetworkSocketType.Stream &&
                (socket->State == NetworkSocketState.CloseWait || socket->State == NetworkSocketState.Closed))
                return 0;
            if (socket->State == NetworkSocketState.Error)
                return socket->LastError != 0 ? socket->LastError : -5;
            if (timeoutTicks == 0 || Kernel.ClockTicks >= deadline) return -11;
            NetworkStack.Poll();
            Kernel.WaitForInterrupt();
        }
    }

    internal static int ReceiveFrom(int handle, byte* destination, int capacity, uint timeoutTicks,
        out uint sourceAddress, out ushort sourcePort)
    {
        sourceAddress = 0;
        sourcePort = 0;
        NetworkSocket* socket = Get(handle);
        if (socket == null || socket->Type != NetworkSocketType.Datagram) return -88;
        int read = Receive(handle, destination, capacity, timeoutTicks);
        if (read > 0)
        {
            sourceAddress = socket->LastReceiveAddress;
            sourcePort = socket->LastReceivePort;
        }
        return read;
    }

    internal static void HandleAppleTalk(uint sourceAddress, ushort sourcePort,
        uint destinationAddress, ushort destinationPort, byte* payload, int length)
    {
        NetworkSocket* sockets = Sockets();
        for (int index = 0; index < MaximumSockets; index++)
        {
            NetworkSocket* socket = (NetworkSocket*)((byte*)sockets + index * SocketStride);
            if (socket->Used == 0 || socket->Family != NetworkAddressFamily.AppleTalk ||
                socket->Type != NetworkSocketType.Datagram || socket->LocalPort != destinationPort) continue;
            byte destinationNode = (byte)destinationAddress;
            if (socket->LocalAddress != 0 && destinationNode != 255 &&
                socket->LocalAddress != destinationAddress) continue;
            if (socket->State == NetworkSocketState.Established &&
                (socket->RemoteAddress != sourceAddress || socket->RemotePort != sourcePort)) continue;
            if (socket->ReceiveLength > socket->ReceiveOffset) continue;
            socket->ReceiveOffset = 0; socket->ReceiveLength = 0;
            socket->LastReceiveAddress = sourceAddress; socket->LastReceivePort = sourcePort;
            QueueReceive(socket, payload, length);
        }
    }

    internal static void HandleUdp(uint sourceAddress, ushort sourcePort, uint destinationAddress,
        ushort destinationPort, byte* payload, int length)
    {
        NetworkSocket* sockets = Sockets();
        for (int index = 0; index < MaximumSockets; index++)
        {
            NetworkSocket* socket = (NetworkSocket*)((byte*)sockets + index * SocketStride);
            if (socket->Used == 0 || socket->Family != NetworkAddressFamily.IPv4 ||
                socket->Type != NetworkSocketType.Datagram || socket->LocalPort != destinationPort) continue;
            if (socket->LocalAddress != 0 && socket->LocalAddress != destinationAddress) continue;
            if (socket->State == NetworkSocketState.Established &&
                (socket->RemoteAddress != sourceAddress || socket->RemotePort != sourcePort)) continue;
            // The bounded socket ABI stores one complete UDP datagram per
            // socket. Preserve message boundaries and endpoint attribution by
            // dropping a newly arrived packet while the previous one is unread.
            if (socket->ReceiveLength > socket->ReceiveOffset) continue;
            socket->ReceiveOffset = 0;
            socket->ReceiveLength = 0;
            socket->LastReceiveAddress = sourceAddress;
            socket->LastReceivePort = sourcePort;
            QueueReceive(socket, payload, length);
        }
    }

    internal static void HandleTcp(uint sourceAddress, ushort sourcePort, uint destinationAddress,
        ushort destinationPort, uint sequence, uint acknowledgment, ushort peerWindow,
        byte flags, byte* payload, int length)
    {
        NetworkSocket* sockets = Sockets();
        for (int index = 0; index < MaximumSockets; index++)
        {
            NetworkSocket* socket = (NetworkSocket*)((byte*)sockets + index * SocketStride);
            if (socket->Used == 0 || socket->Family != NetworkAddressFamily.IPv4 ||
                socket->Type != NetworkSocketType.Stream || socket->State == NetworkSocketState.Listening ||
                socket->LocalPort != destinationPort || socket->RemotePort != sourcePort ||
                socket->RemoteAddress != sourceAddress) continue;
            if ((flags & 0x04) != 0)
            {
                socket->State = NetworkSocketState.Error;
                socket->LastError = -104;
                return;
            }
            socket->PeerWindow = peerWindow;
            if ((flags & 0x10) != 0) HandleAcknowledgment(socket, acknowledgment);
            if (socket->State == NetworkSocketState.SynSent && (flags & 0x12) == 0x12)
            {
                if (acknowledgment != socket->SendSequence) return;
                socket->SendSequence = acknowledgment;
                socket->ReceiveSequence = sequence + 1;
                socket->LastAcknowledged = acknowledgment;
                socket->State = NetworkSocketState.Established;
                NetworkStack.SendTcpSegment(socket, 0x10, null, 0);
                return;
            }
            if (socket->State == NetworkSocketState.SynReceived && (flags & 0x10) != 0)
            {
                if (acknowledgment != socket->SendSequence) return;
                socket->LastAcknowledged = acknowledgment;
                socket->State = NetworkSocketState.Established;
                NetworkSocket* listener = Get(socket->ListenParent);
                if (listener != null && listener->State == NetworkSocketState.Listening &&
                    listener->PendingAcceptHandle < 0)
                    listener->PendingAcceptHandle = index;
                else
                {
                    NetworkStack.SendTcpSegment(socket, 0x14, null, 0);
                    ZeroSocket(socket);
                }
                return;
            }
            if (socket->State != NetworkSocketState.Established &&
                socket->State != NetworkSocketState.FinWait) return;
            int acceptedPayload = 0;
            if (length > 0)
            {
                if (sequence == socket->ReceiveSequence)
                {
                    acceptedPayload = QueueReceive(socket, payload, length);
                    socket->ReceiveSequence += (uint)acceptedPayload;
                }
                // ACK only bytes that were actually retained. If the bounded
                // receive queue is full, the unchanged acknowledgment and zero
                // advertised window force the peer to retain/retransmit data
                // instead of silently corrupting a TLS record.
                NetworkStack.SendTcpSegment(socket, 0x10, null, 0);
            }
            bool finInOrder = (flags & 0x01) != 0 &&
                sequence + (uint)length == socket->ReceiveSequence &&
                (length == 0 || acceptedPayload == length);
            if (finInOrder)
            {
                socket->ReceiveSequence++;
                NetworkStack.SendTcpSegment(socket, 0x10, null, 0);
                if (socket->State == NetworkSocketState.FinWait)
                {
                    socket->State = NetworkSocketState.Closed;
                    socket->TimeWaitDeadline = Kernel.ClockTicks + 6000;
                }
                else socket->State = NetworkSocketState.CloseWait;
            }
            return;
        }

        // Passive-open path. One pending connection per listener is supported in
        // this bounded foundation; callers can accept it before another SYN.
        if ((flags & 0x02) == 0 || (flags & 0x10) != 0) return;
        for (int index = 0; index < MaximumSockets; index++)
        {
            NetworkSocket* listener = (NetworkSocket*)((byte*)sockets + index * SocketStride);
            if (listener->Used == 0 || listener->Family != NetworkAddressFamily.IPv4 ||
                listener->Type != NetworkSocketType.Stream || listener->State != NetworkSocketState.Listening ||
                listener->LocalPort != destinationPort)
                continue;
            if (listener->LocalAddress != 0 && listener->LocalAddress != destinationAddress) continue;
            if (listener->PendingAcceptHandle >= 0) return;
            int childHandle = Open(NetworkSocketType.Stream, NetworkStack.IpProtocolTcp, NetworkAddressFamily.IPv4,
                listener->OwnerProcessId, (UserProcessPersonality)listener->OwnerPersonality);
            if (childHandle < 0) return;
            NetworkSocket* child = Get(childHandle);
            if (child == null) return;
            child->LocalAddress = destinationAddress;
            child->LocalPort = destinationPort;
            child->RemoteAddress = sourceAddress;
            child->RemotePort = sourcePort;
            child->ReceiveSequence = sequence + 1;
            child->SendSequence = (uint)(Kernel.ClockTicks ^ ((ulong)sourcePort << 16) ^ sourceAddress);
            if (child->SendSequence == 0) child->SendSequence = 1;
            child->ListenParent = index;
            child->State = NetworkSocketState.SynReceived;
            if (!NetworkStack.SendTcpSegment(child, 0x12, null, 0, true)) ZeroSocket(child);
            return;
        }
    }

    internal static void TrackTransmission(NetworkSocket* socket, uint sequence,
        byte flags, byte* payload, int payloadLength)
    {
        if (socket == null) return;
        socket->PendingSequence = sequence;
        socket->PendingFlags = flags;
        socket->PendingLength = (ushort)payloadLength;
        socket->SendUnacknowledged = sequence;
        socket->LastTransmitTick = Kernel.ClockTicks;
        socket->RetransmitDeadline = Kernel.ClockTicks + CalculateRetransmissionTimeout(socket);
        socket->RetransmitCount = 0;
        { byte* pending = socket->PendingBuffer; for (int index = 0; index < payloadLength; index++) pending[index] = payload[index]; }
    }

    internal static void Tick()
    {
        NetworkSocket* sockets = Sockets();
        ulong now = Kernel.ClockTicks;
        for (int index = 0; index < MaximumSockets; index++)
        {
            NetworkSocket* socket = (NetworkSocket*)((byte*)sockets + index * SocketStride);
            if (socket->Used == 0) continue;
            if (socket->State == NetworkSocketState.Closed && socket->TimeWaitDeadline != 0 &&
                now >= socket->TimeWaitDeadline)
            {
                ZeroSocket(socket);
                continue;
            }
            if ((socket->PendingFlags == 0 && socket->PendingLength == 0) ||
                socket->RetransmitDeadline == 0 || now < socket->RetransmitDeadline) continue;
            if (socket->RetransmitCount >= 5)
            {
                socket->LastError = -110;
                socket->State = NetworkSocketState.Error;
                socket->PendingFlags = 0;
                socket->PendingLength = 0;
                continue;
            }
            bool sent = socket->Family == NetworkAddressFamily.IPv6
                ? Ipv6NetworkStack.RetransmitTcpSegment(socket)
                : NetworkStack.RetransmitTcpSegment(socket);
            socket->RetransmitCount++;
            uint multiplier = 1U << (socket->RetransmitCount > 4 ? 4 : socket->RetransmitCount);
            socket->RetransmitDeadline = now + CalculateRetransmissionTimeout(socket) * multiplier;
            if (!sent && socket->RetransmitCount >= 5)
            {
                socket->LastError = -5;
                socket->State = NetworkSocketState.Error;
            }
        }
    }

    internal static void HandleAcknowledgment(NetworkSocket* socket, uint acknowledgment)
    {
        if (socket == null) return;
        if (acknowledgment == socket->LastAcknowledged)
        {
            if (socket->DuplicateAcknowledgments < 255) socket->DuplicateAcknowledgments++;
            if (socket->DuplicateAcknowledgments == 3 &&
                (socket->PendingFlags != 0 || socket->PendingLength != 0))
            {
                socket->SlowStartThreshold = socket->CongestionWindow / 2;
                if (socket->SlowStartThreshold < socket->MaximumSegmentSize * 2U)
                    socket->SlowStartThreshold = socket->MaximumSegmentSize * 2U;
                socket->CongestionWindow = socket->SlowStartThreshold + socket->MaximumSegmentSize * 3U;
                socket->RetransmitDeadline = Kernel.ClockTicks;
            }
            return;
        }
        if (acknowledgment < socket->LastAcknowledged || acknowledgment > socket->SendSequence) return;
        socket->DuplicateAcknowledgments = 0;
        socket->LastAcknowledged = acknowledgment;
        uint pendingAdvance = socket->PendingLength;
        if ((socket->PendingFlags & 0x02) != 0) pendingAdvance++;
        if ((socket->PendingFlags & 0x01) != 0) pendingAdvance++;
        uint pendingEnd = socket->PendingSequence + pendingAdvance;
        if ((socket->PendingFlags != 0 || socket->PendingLength != 0) && acknowledgment >= pendingEnd)
        {
            ulong sample = Kernel.ClockTicks > socket->LastTransmitTick
                ? Kernel.ClockTicks - socket->LastTransmitTick : 1;
            if (socket->SmoothedRoundTrip == 0)
            {
                socket->SmoothedRoundTrip = sample;
                socket->RoundTripVariance = sample / 2;
            }
            else
            {
                ulong difference = socket->SmoothedRoundTrip > sample
                    ? socket->SmoothedRoundTrip - sample : sample - socket->SmoothedRoundTrip;
                socket->RoundTripVariance = (socket->RoundTripVariance * 3 + difference) / 4;
                socket->SmoothedRoundTrip = (socket->SmoothedRoundTrip * 7 + sample) / 8;
            }
            socket->PendingFlags = 0;
            socket->PendingLength = 0;
            socket->RetransmitDeadline = 0;
            socket->RetransmitCount = 0;
            if (socket->CongestionWindow < socket->SlowStartThreshold)
                socket->CongestionWindow += socket->MaximumSegmentSize;
            else
            {
                uint increase = (uint)socket->MaximumSegmentSize * socket->MaximumSegmentSize /
                    (socket->CongestionWindow == 0 ? 1U : socket->CongestionWindow);
                socket->CongestionWindow += increase == 0 ? 1U : increase;
            }
        }
    }

    private static ulong CalculateRetransmissionTimeout(NetworkSocket* socket)
    {
        ulong timeout = socket->SmoothedRoundTrip + socket->RoundTripVariance * 4;
        if (timeout < 20) timeout = 20;
        if (timeout > 6000) timeout = 6000;
        return timeout;
    }

    internal static void PrintSockets()
    {
        Kernel.ConsoleWriteLine("HANDLE TYPE STATE LOCAL REMOTE RX");
        NetworkSocket* sockets = Sockets();
        for (int index = 0; index < MaximumSockets; index++)
        {
            NetworkSocket* socket = (NetworkSocket*)((byte*)sockets + index * SocketStride);
            if (socket->Used == 0) continue;
            Kernel.ConsoleWriteUnsigned((ulong)index);
            Kernel.ConsoleWrite(socket->Type == NetworkSocketType.Stream ? " TCP " : " UDP ");
            Kernel.ConsoleWriteUnsigned((ulong)socket->State);
            Kernel.ConsoleWrite(" ");
            if (socket->Family == NetworkAddressFamily.IPv6)
            {
                { byte* local = socket->LocalAddressV6; Ipv6AddressUtility.Print(local); }
            }
            else NetworkStack.PrintAddress(socket->LocalAddress);
            Kernel.ConsoleWrite(":");
            Kernel.ConsoleWriteUnsigned(socket->LocalPort);
            Kernel.ConsoleWrite(" ");
            if (socket->Family == NetworkAddressFamily.IPv6)
            {
                { byte* remote = socket->RemoteAddressV6; Ipv6AddressUtility.Print(remote); }
            }
            else NetworkStack.PrintAddress(socket->RemoteAddress);
            Kernel.ConsoleWrite(":");
            Kernel.ConsoleWriteUnsigned(socket->RemotePort);
            Kernel.ConsoleWrite(" ");
            Kernel.ConsoleWriteUnsigned(socket->ReceiveLength - socket->ReceiveOffset);
            Kernel.ConsoleWriteLine("");
        }
    }

    internal static NetworkSocket* Get(int handle)
    {
        if (handle < 0 || handle >= MaximumSockets) return null;
        NetworkSocket* socket = (NetworkSocket*)((byte*)Sockets() + handle * SocketStride);
        return socket->Used == 0 ? null : socket;
    }

    private static int QueueReceive(NetworkSocket* socket, byte* payload, int length)
    {
        if (socket == null || payload == null || length <= 0) return 0;
        NormalizeReceiveQueue(socket);
        byte* buffer = socket->ReceiveBuffer;
        if (socket->ReceiveOffset != 0)
        {
            uint unread = GetUnreadReceiveBytes(socket);
            for (uint index = 0; index < unread; index++)
                buffer[index] = buffer[socket->ReceiveOffset + index];
            socket->ReceiveOffset = 0;
            socket->ReceiveLength = unread;
        }
        uint available = (uint)NetworkSocketLimits.ReceiveBufferCapacity - socket->ReceiveLength;
        int accepted = (uint)length > available ? (int)available : length;
        for (int index = 0; index < accepted; index++)
            buffer[socket->ReceiveLength + (uint)index] = payload[index];
        socket->ReceiveLength += (uint)accepted;
        return accepted;
    }

    private static ushort NextEphemeralPort()
    {
        ushort value = s_nextEphemeralPort++;
        if (s_nextEphemeralPort < 49152 || s_nextEphemeralPort == 0) s_nextEphemeralPort = 49152;
        return value;
    }

    private static NetworkSocket* Sockets()
    {
        fixed (byte* bytes = s_storage.Bytes) return (NetworkSocket*)bytes;
    }

    private static void ZeroSocket(NetworkSocket* socket)
    {
        byte* bytes = (byte*)socket;
        for (int index = 0; index < SocketStride; index++) bytes[index] = 0;
    }
}

internal static unsafe partial class NetworkStack
{
    private const ushort EtherTypeIpv4 = 0x0800;
    private const ushort EtherTypeArp = 0x0806;
    private const ushort EtherTypeIpv6 = 0x86DD;
    private const byte IpProtocolIcmp = 1;
    internal const byte IpProtocolTcp = 6;
    private const byte IpProtocolUdp = 17;
    private const int EthernetHeaderLength = 14;
    private const int Ipv4HeaderLength = 20;
    private const uint BroadcastAddress = 0xFFFFFFFFU;
    private const uint MulticastDnsAddress = 0xE00000FBU; // 224.0.0.251
    private const uint LlmnrAddress = 0xE00000FCU;        // 224.0.0.252
    private const ulong NtpToUnixEpochSeconds = 2208988800UL;

    private enum DnsQueryMode : byte
    {
        None,
        Unicast,
        MulticastDns,
        Llmnr
    }

    private enum DhcpClientState : byte
    {
        Idle,
        Discovering,
        Offered,
        Requesting,
        Bound,
        Failed,
        StaticFallback
    }

    private enum Ipv4ConfigurationSource : byte
    {
        None,
        Dhcp,
        Static,
        Fallback
    }

    private static NetworkPacketStorage s_receiveStorage;
    private static NetworkPacketStorage s_transmitStorage;
    private static NetworkMacStorage s_macStorage;
    private static ArpCacheStorage s_arpStorage;
    private static uint s_address;
    private static uint s_netmask;
    private static uint s_gateway;
    private static uint s_dnsServer;
    private static uint s_dhcpServer;
    private static uint s_leaseSeconds;
    private static bool s_initialized;
    private static bool s_configured;
    private static DhcpClientState s_dhcpState;
    private static uint s_dhcpTransaction;
    private static uint s_offeredAddress;
    private static uint s_offeredMask;
    private static uint s_offeredGateway;
    private static uint s_offeredDns;
    private static uint s_offeredServer;
    private static ushort s_ipIdentification;
    private static ushort s_dnsTransaction;
    private static uint s_dnsResult;
    private static DnsQueryMode s_dnsQueryMode;
    private static ushort s_pingIdentifier;
    private static ushort s_pingSequence;
    private static bool s_pingReply;
    private static uint s_pingReplyAddress;
    private static ulong s_pingReplyTick;
    private static ulong s_packetsReceived;
    private static ulong s_packetsTransmitted;
    private static ulong s_packetsDropped;
    private static bool s_automaticConfigurationEnabled;
    private static ulong s_dhcpDeadlineTick;
    private static ulong s_dhcpResendTick;
    private static ulong s_dhcpRetryTick;
    private static uint s_dhcpAttempt;
    private static uint s_dhcpConsecutiveFailures;
    private static uint s_fallbackAddress;
    private static uint s_fallbackNetmask;
    private static uint s_fallbackGateway;
    private static uint s_fallbackDns;
    private static bool s_fallbackEnabled;
    private static Ipv4ConfigurationSource s_configurationSource;
    private const uint DhcpFailuresBeforeFallback = 1;

    internal static bool IsInitialized => s_initialized;
    internal static bool IsConfigured => s_configured;
    internal static bool LinkUp => NetworkDeviceRuntime.LinkUp;
    internal static string DeviceName => NetworkDeviceRuntime.DeviceName;
    internal static string DhcpStateName => s_dhcpState switch
    {
        DhcpClientState.Idle => "IDLE",
        DhcpClientState.Discovering => "DISCOVERING",
        DhcpClientState.Offered => "OFFERED",
        DhcpClientState.Requesting => "REQUESTING",
        DhcpClientState.Bound => "BOUND",
        DhcpClientState.Failed => "FAILED",
        DhcpClientState.StaticFallback => "STATIC-FALLBACK",
        _ => "UNKNOWN"
    };
    internal static uint Address => s_address;
    internal static uint Netmask => s_netmask;
    internal static uint Gateway => s_gateway;
    internal static uint DnsServer => s_dnsServer;
    internal static ulong PacketsReceived => s_packetsReceived;
    internal static ulong PacketsTransmitted => s_packetsTransmitted;
    internal static ulong PacketsDropped => s_packetsDropped;

    internal static void Initialize()
    {
        Kernel.ConsoleWriteLine("[NET] Selecting detected PCI Ethernet driver: VirtIO, VMXNET3, Intel, Realtek, or AMD PCnet...");
        s_initialized = NetworkDeviceRuntime.Initialize();
        s_configured = false;
        s_dhcpState = DhcpClientState.Idle;
        s_automaticConfigurationEnabled = false;
        s_dhcpDeadlineTick = 0;
        s_dhcpResendTick = 0;
        s_dhcpRetryTick = 0;
        s_dhcpAttempt = 0;
        s_dhcpConsecutiveFailures = 0;
        s_fallbackAddress = 0;
        s_fallbackNetmask = 0;
        s_fallbackGateway = 0;
        s_fallbackDns = 0;
        s_fallbackEnabled = false;
        s_configurationSource = Ipv4ConfigurationSource.None;
        if (!s_initialized)
        {
            Kernel.ConsoleWriteLine("[NET] No NIC driver initialized; see PCI IDs and supported hardware families.");
            return;
        }
        NetworkDeviceRuntime.CopyMac(Mac());
        Kernel.ConsoleWrite("[NET] ");
        Kernel.ConsoleWrite(NetworkDeviceRuntime.DeviceName);
        Kernel.ConsoleWrite(" MAC ");
        PrintMac(Mac());
        Kernel.ConsoleWrite(NetworkDeviceRuntime.LinkUp ? " link up" : " link pending");
        Kernel.ConsoleWriteLine("");
        if (!NetworkPolicyEngine.Initialize())
            Kernel.ConsoleWriteLine("[FW] Policy allocation failed; network traffic remains fail-closed.");
        if (!Ipv6NetworkStack.Initialize())
            Kernel.ConsoleWriteLine("[IPv6] Initialization unavailable; IPv4 remains active.");
        if (!AppleTalkRuntime.Initialize())
            Kernel.ConsoleWriteLine("[ATALK] EtherTalk Phase 2 initialization unavailable.");
        if (!NetworkServiceRuntime.Initialize())
            Kernel.ConsoleWriteLine("[NETSVC] Service allocation failed; direct protocol APIs remain available.");
        if (!Ipv4ReassemblyRuntime.Initialize())
            Kernel.ConsoleWriteLine("[IPv4] Fragment reassembly allocation failed; fragmented datagrams fail closed.");
        Kernel.ConsoleWriteLine("[NET] Ethernet, AARP/AppleTalk, ARP/NDP, IPv4/IPv6, ICMP, UDP, TCP, DHCP, DNS, mDNS, LLMNR, and IPv4 reassembly initialized.");
    }

    internal static bool ConfigureFromStorage(uint timeoutTicks)
    {
        byte* path = stackalloc byte[32];
        int pathLength = CopyAscii(path, 32, "CONFIG/NETWORK.CFG");
        byte* config = stackalloc byte[4096];
        int read;
        if (!StorageStack.ReadFile(path, pathLength, config, 4096, out read) || read <= 0)
            return ConfigureDhcp(timeoutTicks);
        LoadDhcpFallbackConfiguration(config, read);
        byte* mode = stackalloc byte[16];
        int modeLength = ReadConfigValue(config, read, "MODE", mode, 16);
        if (AsciiEquals(mode, modeLength, "STATIC"))
        {
            byte* value = stackalloc byte[32];
            uint address = 0; uint netmask = 0; uint gateway = 0; uint dns = 0;
            int valueLength = ReadConfigValue(config, read, "ADDRESS", value, 32);
            bool valid = TryParseAddress(value, valueLength, out address);
            valueLength = ReadConfigValue(config, read, "NETMASK", value, 32);
            valid = valid && TryParseAddress(value, valueLength, out netmask);
            valueLength = ReadConfigValue(config, read, "GATEWAY", value, 32);
            valid = valid && TryParseAddress(value, valueLength, out gateway);
            valueLength = ReadConfigValue(config, read, "DNS", value, 32);
            valid = valid && TryParseAddress(value, valueLength, out dns);
            return valid && ConfigureStatic(address, netmask, gateway, dns);
        }
        return ConfigureDhcp(timeoutTicks);
    }

    internal static bool ConfigureDhcpPersistent(uint timeoutTicks)
    {
        if (!SaveConfiguration(true, 0, 0, 0, 0)) return false;
        return ConfigureDhcp(timeoutTicks);
    }

    internal static bool ConfigureStaticPersistent(uint address, uint netmask, uint gateway, uint dns)
    {
        if (!ConfigureStatic(address, netmask, gateway, dns)) return false;
        return SaveConfiguration(false, address, netmask, gateway, dns);
    }

    internal static bool ConfigureDhcp(uint timeoutTicks)
    {
        if (!s_initialized) return false;
        if (!Kernel.MonotonicClockReady)
        {
            // Boot reaches network policy before timer interrupt delivery. Never
            // enter an HLT-based timeout loop while ClockTicks is still frozen.
            // The desktop task loop will service this request after the clock is ready.
            BeginAutomaticConfiguration();
            Kernel.ConsoleWriteLine("[NET] DHCP deferred until the monotonic clock is active.");
            return false;
        }
        ulong linkDeadline = Kernel.ClockTicks + 200;
        while (!NetworkDeviceRuntime.LinkUp && Kernel.ClockTicks < linkDeadline)
        {
            PollReceiveOnly();
            Kernel.WaitForInterrupt();
        }
        if (!NetworkDeviceRuntime.LinkUp) return false;
        StartDhcpAttempt(timeoutTicks == 0 ? 400U : timeoutTicks);
        while (Kernel.ClockTicks < s_dhcpDeadlineTick)
        {
            Poll();
            if (s_configured) return true;
            if (s_dhcpState == DhcpClientState.Failed) return false;
            Kernel.WaitForInterrupt();
        }
        FailDhcpAttempt();
        return s_configured;
    }

    internal static void BeginAutomaticConfiguration()
    {
        if (!s_initialized) return;
        s_automaticConfigurationEnabled = true;
        s_dhcpRetryTick = Kernel.ClockTicks;
        if (s_dhcpState == DhcpClientState.Failed) s_dhcpState = DhcpClientState.Idle;
    }

    internal static void StopAutomaticConfiguration()
    {
        s_automaticConfigurationEnabled = false;
    }

    private static void StartDhcpAttempt(uint timeoutTicks)
    {
        s_configured = false;
        s_address = 0;
        s_netmask = 0;
        s_gateway = 0;
        s_dnsServer = 0;
        s_dhcpServer = 0;
        s_dhcpAttempt++;
        s_configurationSource = Ipv4ConfigurationSource.None;
        s_dhcpTransaction = (uint)(Kernel.ClockTicks ^ 0xD3280001UL ^ (s_dhcpAttempt * 0x9E3779B9U));
        if (s_dhcpTransaction == 0) s_dhcpTransaction = 0xD3280001U;
        s_dhcpState = DhcpClientState.Discovering;
        s_dhcpDeadlineTick = Kernel.ClockTicks + (timeoutTicks == 0 ? 400UL : timeoutTicks);
        s_dhcpResendTick = Kernel.ClockTicks + 100;
        if (!SendDhcpDiscover())
        {
            FailDhcpAttempt();
            return;
        }
    }

    private static void ServiceAutomaticConfiguration()
    {
        if (!s_automaticConfigurationEnabled || !s_initialized || s_configured) return;
        ulong now = Kernel.ClockTicks;
        if (!NetworkDeviceRuntime.LinkUp)
        {
            s_dhcpState = DhcpClientState.Idle;
            s_dhcpRetryTick = now + 100;
            return;
        }
        if (s_dhcpState == DhcpClientState.Idle || s_dhcpState == DhcpClientState.Failed)
        {
            if (now >= s_dhcpRetryTick) StartDhcpAttempt(500);
            return;
        }
        if (s_dhcpState == DhcpClientState.Offered)
        {
            s_dhcpState = DhcpClientState.Requesting;
            if (!SendDhcpRequest())
            s_dhcpResendTick = now + 100;
        }
        if (s_dhcpState == DhcpClientState.Bound) return;
        if (now >= s_dhcpDeadlineTick)
        {
            FailDhcpAttempt();
            if (!s_configured) s_dhcpRetryTick = now + 300;
            return;
        }
        if (now >= s_dhcpResendTick)
        {
            if (s_dhcpState == DhcpClientState.Discovering)
                _ = SendDhcpDiscover();
            else if (s_dhcpState == DhcpClientState.Requesting)
                _ = SendDhcpRequest();
            s_dhcpResendTick = now + 100;
        }
    }

    private static void FailDhcpAttempt()
    {
        s_dhcpConsecutiveFailures++;
        if (s_fallbackEnabled && s_dhcpConsecutiveFailures >= DhcpFailuresBeforeFallback &&
            ApplyStaticFallback()) return;
        s_dhcpState = DhcpClientState.Failed;
    }

    private static bool ApplyStaticFallback()
    {
        if (!s_fallbackEnabled || s_fallbackAddress == 0 || s_fallbackNetmask == 0 ||
            !NetworkDeviceRuntime.LinkUp) return false;
        s_address = s_fallbackAddress;
        s_netmask = s_fallbackNetmask;
        s_gateway = s_fallbackGateway;
        s_dnsServer = s_fallbackDns;
        s_dhcpServer = 0;
        s_leaseSeconds = 0;
        s_configured = true;
        s_configurationSource = Ipv4ConfigurationSource.Fallback;
        s_dhcpState = DhcpClientState.StaticFallback;
        NetworkPolicyEngine.ConfigureIpv4Interface(s_address, s_netmask, s_gateway);
        SendGratuitousArp();
        Kernel.ConsoleWrite("[NET] DHCP did not complete; deterministic QEMU fallback activated at ");
        PrintAddress(s_address);
        Kernel.ConsoleWriteLine(".");
        return true;
    }

    private static void LoadDhcpFallbackConfiguration(byte* config, int length)
    {
        s_fallbackEnabled = false;
        s_fallbackAddress = 0;
        s_fallbackNetmask = 0;
        s_fallbackGateway = 0;
        s_fallbackDns = 0;
        if (config == null || length <= 0) return;
        byte* value = stackalloc byte[32];
        int valueLength = ReadConfigValue(config, length, "FALLBACK_ADDRESS", value, 32);
        bool valid = TryParseAddress(value, valueLength, out s_fallbackAddress) && s_fallbackAddress != 0;
        valueLength = ReadConfigValue(config, length, "FALLBACK_NETMASK", value, 32);
        valid = valid && TryParseAddress(value, valueLength, out s_fallbackNetmask) && s_fallbackNetmask != 0;
        valueLength = ReadConfigValue(config, length, "FALLBACK_GATEWAY", value, 32);
        if (!TryParseAddress(value, valueLength, out s_fallbackGateway)) s_fallbackGateway = 0;
        valueLength = ReadConfigValue(config, length, "FALLBACK_DNS", value, 32);
        if (!TryParseAddress(value, valueLength, out s_fallbackDns)) s_fallbackDns = 0;
        s_fallbackEnabled = valid;
    }

    internal static bool ConfigureStatic(uint address, uint netmask, uint gateway, uint dns)
    {
        if (!s_initialized || address == 0 || netmask == 0) return false;
        s_address = address;
        s_netmask = netmask;
        s_gateway = gateway;
        s_dnsServer = dns;
        s_dhcpServer = 0;
        s_leaseSeconds = 0;
        s_configured = true;
        s_automaticConfigurationEnabled = false;
        s_dhcpConsecutiveFailures = 0;
        s_configurationSource = Ipv4ConfigurationSource.Static;
        s_dhcpState = DhcpClientState.Bound;
        NetworkPolicyEngine.ConfigureIpv4Interface(address, netmask, gateway);
        if (NetworkDeviceRuntime.LinkUp) SendGratuitousArp();
        return true;
    }

    internal static void Poll()
    {
        NetworkDeviceRuntime.Service();
        PollReceiveOnly();
        ServiceAutomaticConfiguration();
        NetworkSocketManager.Tick();
        NetworkPolicyEngine.Tick();
        Ipv4ReassemblyRuntime.Tick();
        Ipv6NetworkStack.Tick();
    }

    internal static void PollReceiveOnly()
    {
        if (!s_initialized) return;
        fixed (byte* packet = s_receiveStorage.Bytes)
        {
            for (int count = 0; count < 32; count++)
            {
                int length;
                if (!NetworkDeviceRuntime.TryReceive(packet, 2048, out length)) break;
                s_packetsReceived++;
                ProcessEthernet(packet, length);
            }
        }
    }

    internal static bool SendUdp(ushort sourcePort, ushort destinationPort, uint destinationAddress,
        byte* payload, int payloadLength)
    {
        return SendUdpInternal(null, sourcePort, destinationPort, destinationAddress, payload, payloadLength);
    }

    internal static bool SendUdpForSocket(NetworkSocket* socket, uint destinationAddress,
        ushort destinationPort, byte* payload, int payloadLength)
    {
        if (socket == null || socket->Family != NetworkAddressFamily.IPv4) return false;
        return SendUdpInternal(socket, socket->LocalPort, destinationPort,
            destinationAddress, payload, payloadLength);
    }

    private static bool SendUdpInternal(NetworkSocket* socket, ushort sourcePort,
        ushort destinationPort, uint destinationAddress, byte* payload, int payloadLength)
    {
        if (!s_configured || sourcePort == 0 || destinationPort == 0 || payloadLength < 0 ||
            payloadLength > 1400) return false;
        NetworkPacketContext context = default;
        context.Family = NetworkProtocolFamily.IPv4;
        context.Chain = FirewallChain.Output;
        context.Protocol = IpProtocolUdp;
        context.SourceAddress = socket != null && socket->LocalAddress != 0 ? socket->LocalAddress : s_address;
        context.DestinationAddress = destinationAddress;
        context.SourcePort = sourcePort;
        context.DestinationPort = destinationPort;
        context.OutgoingInterface = 2;
        context.PacketLength = Ipv4HeaderLength + 8 + payloadLength;
        if (socket != null)
        {
            context.OwnerProcessId = socket->OwnerProcessId;
            context.OwnerPersonality = socket->OwnerPersonality;
        }
        if (!NetworkPolicyEngine.EvaluateOutput(&context)) return false;
        byte* destinationMac = stackalloc byte[6];
        if (!ResolveDestinationMac(context.DestinationAddress, destinationMac, 120)) return false;
        return SendUdpRaw(Mac(), destinationMac, context.SourceAddress, context.DestinationAddress,
            context.SourcePort, context.DestinationPort, payload, payloadLength);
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
        if (socket == null || socket->Family != NetworkAddressFamily.IPv4 || !s_configured ||
            socket->RemoteAddress == 0 || socket->LocalPort == 0 || socket->RemotePort == 0 ||
            payloadLength < 0 || payloadLength > socket->MaximumSegmentSize) return false;
        NetworkPacketContext context = default;
        context.Family = NetworkProtocolFamily.IPv4;
        context.Chain = FirewallChain.Output;
        context.Protocol = IpProtocolTcp;
        context.TcpFlags = flags;
        context.SourceAddress = socket->LocalAddress != 0 ? socket->LocalAddress : s_address;
        context.DestinationAddress = socket->RemoteAddress;
        context.SourcePort = socket->LocalPort;
        context.DestinationPort = socket->RemotePort;
        context.OwnerProcessId = socket->OwnerProcessId;
        context.OwnerPersonality = socket->OwnerPersonality;
        context.OutgoingInterface = 2;
        context.PacketLength = Ipv4HeaderLength + 20 + payloadLength;
        if (!NetworkPolicyEngine.EvaluateOutput(&context)) return false;
        byte* destinationMac = stackalloc byte[6];
        if (!ResolveDestinationMac(context.DestinationAddress, destinationMac, 120)) return false;
        fixed (byte* frame = s_transmitStorage.Bytes)
        {
            int tcpLength = 20 + payloadLength;
            int ipLength = Ipv4HeaderLength + tcpLength;
            int frameLength = EthernetHeaderLength + ipLength;
            WriteEthernetHeader(frame, destinationMac, Mac(), EtherTypeIpv4);
            WriteIpv4Header(frame + EthernetHeaderLength, ipLength, IpProtocolTcp,
                context.SourceAddress, context.DestinationAddress);
            byte* tcp = frame + EthernetHeaderLength + Ipv4HeaderLength;
            WriteNetwork16(tcp, context.SourcePort);
            WriteNetwork16(tcp + 2, context.DestinationPort);
            WriteNetwork32(tcp + 4, sequence);
            WriteNetwork32(tcp + 8, socket->ReceiveSequence);
            tcp[12] = 5 << 4;
            tcp[13] = flags;
            ushort advertised = NetworkSocketManager.GetAdvertisedReceiveWindow(socket);
            WriteNetwork16(tcp + 14, advertised);
            WriteNetwork16(tcp + 16, 0);
            WriteNetwork16(tcp + 18, 0);
            for (int index = 0; index < payloadLength; index++) tcp[20 + index] = payload[index];
            ushort checksum = ComputeTransportChecksum(context.SourceAddress, context.DestinationAddress,
                IpProtocolTcp, tcp, tcpLength);
            WriteNetwork16(tcp + 16, checksum);
            if (!SendFrame(frame, frameLength)) return false;
            uint advance = (uint)payloadLength;
            if ((flags & 0x02) != 0) advance++;
            if ((flags & 0x01) != 0) advance++;
            if (trackRetransmission && advance != 0)
                NetworkSocketManager.TrackTransmission(socket, sequence, flags, payload, payloadLength);
            if (advanceSequence) socket->SendSequence = sequence + advance;
            return true;
        }
    }

    internal static bool Ping(byte* target, int targetLength, uint timeoutTicks)
    {
        uint address;
        if (!TryParseAddress(target, targetLength, out address))
        {
            if (!ResolveName(target, targetLength, out address, timeoutTicks))
            {
                Kernel.ConsoleWriteLine("ping: address or DNS resolution failed");
                return false;
            }
        }
        if (!s_configured)
        {
            Kernel.ConsoleWriteLine("ping: interface is not configured");
            return false;
        }
        byte* destinationMac = stackalloc byte[6];
        if (!ResolveDestinationMac(address, destinationMac, timeoutTicks))
        {
            Kernel.ConsoleWriteLine("ping: ARP resolution failed");
            return false;
        }
        s_pingIdentifier = (ushort)(0xD000U | ((uint)Kernel.ClockTicks & 0x0FFFU));
        s_pingSequence++;
        s_pingReply = false;
        s_pingReplyAddress = address;
        ulong start = Kernel.ClockTicks;
        fixed (byte* frame = s_transmitStorage.Bytes)
        {
            int payloadLength = 32;
            int icmpLength = 8 + payloadLength;
            int ipLength = Ipv4HeaderLength + icmpLength;
            WriteEthernetHeader(frame, destinationMac, Mac(), EtherTypeIpv4);
            WriteIpv4Header(frame + EthernetHeaderLength, ipLength, IpProtocolIcmp, s_address, address);
            byte* icmp = frame + EthernetHeaderLength + Ipv4HeaderLength;
            icmp[0] = 8; icmp[1] = 0;
            WriteNetwork16(icmp + 2, 0);
            WriteNetwork16(icmp + 4, s_pingIdentifier);
            WriteNetwork16(icmp + 6, s_pingSequence);
            for (int index = 0; index < payloadLength; index++) icmp[8 + index] = (byte)('A' + index % 26);
            WriteNetwork16(icmp + 2, ComputeChecksum(icmp, icmpLength));
            if (!SendFrame(frame, EthernetHeaderLength + ipLength)) return false;
        }
        ulong deadline = start + (timeoutTicks == 0 ? 200UL : timeoutTicks);
        while (Kernel.ClockTicks < deadline)
        {
            Poll();
            if (s_pingReply)
            {
                Kernel.ConsoleWrite("reply from ");
                PrintAddress(address);
                Kernel.ConsoleWrite(" time=");
                Kernel.ConsoleWriteUnsigned(s_pingReplyTick - start);
                Kernel.ConsoleWriteLine(" ticks");
                return true;
            }
            Kernel.WaitForInterrupt();
        }
        Kernel.ConsoleWriteLine("request timed out");
        return false;
    }

    internal static bool ResolveName(byte* name, int nameLength, out uint address, uint timeoutTicks)
    {
        address = 0;
        if (TryParseAddress(name, nameLength, out address)) return true;
        if (!s_configured || name == null || nameLength <= 0 || nameLength > 253) return false;
        if (nameLength <= 63 && NetworkServiceRuntime.TryGetIpv4(name, nameLength, out address)) return true;

        bool localName = AsciiEndsWith(name, nameLength, ".LOCAL");
        if (localName && ResolveDnsQuery(name, nameLength, MulticastDnsAddress,
            5353, 5353, DnsQueryMode.MulticastDns, false, timeoutTicks, out address))
        {
            if (nameLength <= 63) NetworkServiceRuntime.StoreIpv4(name, nameLength, address, 120);
            return true;
        }

        if (s_dnsServer != 0 && ResolveDnsQuery(name, nameLength, s_dnsServer,
            53, 0, DnsQueryMode.Unicast, true, timeoutTicks, out address))
        {
            if (nameLength <= 63) NetworkServiceRuntime.StoreIpv4(name, nameLength, address, 300);
            return true;
        }

        // Single-label names receive a bounded LLMNR fallback. This provides
        // standards-based local name discovery used by Windows and supported by
        // Linux, macOS, and Android applications without guessing host ABIs.
        if (!ContainsByte(name, nameLength, (byte)'.') && ResolveDnsQuery(name, nameLength,
            LlmnrAddress, 5355, 0, DnsQueryMode.Llmnr, false, timeoutTicks, out address))
        {
            if (nameLength <= 63) NetworkServiceRuntime.StoreIpv4(name, nameLength, address, 30);
            return true;
        }
        return false;
    }

    private static bool ResolveDnsQuery(byte* name, int nameLength, uint destinationAddress,
        ushort destinationPort, ushort sourcePort, DnsQueryMode mode, bool recursive,
        uint timeoutTicks, out uint address)
    {
        address = 0;
        byte* query = stackalloc byte[512];
        for (int index = 0; index < 512; index++) query[index] = 0;
        s_dnsTransaction++;
        if (s_dnsTransaction == 0) s_dnsTransaction = 1;
        ushort transaction = mode == DnsQueryMode.MulticastDns ? (ushort)0 : s_dnsTransaction;
        WriteNetwork16(query, transaction);
        WriteNetwork16(query + 2, recursive ? (ushort)0x0100 : (ushort)0);
        WriteNetwork16(query + 4, 1);
        int position = 12;
        int labelStart = 0;
        for (int index = 0; index <= nameLength; index++)
        {
            bool end = index == nameLength || name[index] == (byte)'.';
            if (!end) continue;
            int labelLength = index - labelStart;
            if (labelLength <= 0 || labelLength > 63 || position + labelLength + 6 >= 512) return false;
            query[position++] = (byte)labelLength;
            for (int character = 0; character < labelLength; character++)
                query[position++] = name[labelStart + character];
            labelStart = index + 1;
        }
        query[position++] = 0;
        WriteNetwork16(query + position, 1); position += 2;
        WriteNetwork16(query + position, 1); position += 2;
        s_dnsResult = 0;
        s_dnsQueryMode = mode;
        if (sourcePort == 0) sourcePort = (ushort)(53000 + (s_dnsTransaction % 1000));
        if (!SendUdp(sourcePort, destinationPort, destinationAddress, query, position))
        {
            s_dnsQueryMode = DnsQueryMode.None;
            return false;
        }
        ulong deadline = Kernel.ClockTicks + (timeoutTicks == 0 ? 300UL : timeoutTicks);
        while (Kernel.ClockTicks < deadline)
        {
            Poll();
            if (s_dnsResult != 0)
            {
                address = s_dnsResult;
                s_dnsQueryMode = DnsQueryMode.None;
                return true;
            }
            Kernel.WaitForInterrupt();
        }
        s_dnsQueryMode = DnsQueryMode.None;
        return false;
    }

    internal static bool HttpGet(byte* host, int hostLength, byte* path, int pathLength)
    {
        if (host == null || hostLength <= 0 || hostLength > 120) return false;
        uint address;
        if (!ResolveName(host, hostLength, out address, 300))
        {
            Kernel.ConsoleWriteLine("httpget: DNS resolution failed");
            return false;
        }
        int handle = NetworkSocketManager.Open(NetworkSocketType.Stream, IpProtocolTcp);
        if (handle < 0 || !NetworkSocketManager.Connect(handle, address, 80, 400))
        {
            Kernel.ConsoleWriteLine("httpget: TCP connection failed");
            if (handle >= 0) NetworkSocketManager.Close(handle);
            return false;
        }
        byte* request = stackalloc byte[512];
        int position = 0;
        AppendAscii(request, 512, ref position, "GET ");
        if (path == null || pathLength <= 0) AppendAscii(request, 512, ref position, "/");
        else for (int index = 0; index < pathLength && position < 500; index++) request[position++] = path[index];
        AppendAscii(request, 512, ref position, " HTTP/1.1\r\nHost: ");
        for (int index = 0; index < hostLength && position < 500; index++) request[position++] = host[index];
        AppendAscii(request, 512, ref position, "\r\nConnection: close\r\nUser-Agent: FusionOS/0.62\r\n\r\n");
        if (NetworkSocketManager.Send(handle, request, position) < 0)
        {
            NetworkSocketManager.Close(handle);
            Kernel.ConsoleWriteLine("httpget: send failed");
            return false;
        }
        byte* response = stackalloc byte[1024];
        int total = 0;
        ulong deadline = Kernel.ClockTicks + 600;
        while (Kernel.ClockTicks < deadline && total < 8192)
        {
            int read = NetworkSocketManager.Receive(handle, response, 1024, 50);
            if (read > 0)
            {
                total += read;
                for (int index = 0; index < read; index++)
                {
                    byte value = response[index];
                    Kernel.ConsoleWriteByte(value == '\r' || value == '\n' || value == '\t' ||
                        (value >= 0x20 && value <= 0x7E) ? value : (byte)'.');
                }
                deadline = Kernel.ClockTicks + 150;
            }
            else
            {
                NetworkSocket* socket = NetworkSocketManager.Get(handle);
                if (socket == null || socket->State == NetworkSocketState.Closed ||
                    socket->State == NetworkSocketState.CloseWait || socket->State == NetworkSocketState.Error)
                    break;
            }
        }
        NetworkSocketManager.Close(handle);
        if (total == 0) Kernel.ConsoleWriteLine("httpget: no response data");
        else Kernel.ConsoleWriteLine("");
        return total > 0;
    }

    internal static bool HttpGetToBuffer(byte* host, int hostLength, byte* path, int pathLength,
        byte* destination, int capacity, out int bytesReceived, out int statusCode)
    {
        bytesReceived = 0;
        statusCode = 0;
        if (host == null || hostLength <= 0 || hostLength > 120 || destination == null || capacity <= 0)
            return false;
        uint address;
        if (!ResolveName(host, hostLength, out address, 300)) return false;
        int handle = NetworkSocketManager.Open(NetworkSocketType.Stream, IpProtocolTcp);
        if (handle < 0 || !NetworkSocketManager.Connect(handle, address, 80, 400))
        {
            if (handle >= 0) NetworkSocketManager.Close(handle);
            return false;
        }
        byte* request = stackalloc byte[512];
        int position = 0;
        AppendAscii(request, 512, ref position, "GET ");
        if (path == null || pathLength <= 0) AppendAscii(request, 512, ref position, "/");
        else for (int index = 0; index < pathLength && position < 500; index++) request[position++] = path[index];
        AppendAscii(request, 512, ref position, " HTTP/1.1\r\nHost: ");
        for (int index = 0; index < hostLength && position < 500; index++) request[position++] = host[index];
        AppendAscii(request, 512, ref position,
            "\r\nConnection: close\r\nAccept-Encoding: identity\r\nAccept: text/html,text/plain;q=0.9,*/*;q=0.1\r\nUser-Agent: DefenderBrowser/0.59\r\n\r\n");
        if (NetworkSocketManager.Send(handle, request, position) < 0)
        {
            NetworkSocketManager.Close(handle);
            return false;
        }
        ulong deadline = Kernel.ClockTicks + 800;
        while (Kernel.ClockTicks < deadline && bytesReceived < capacity - 1)
        {
            int remaining = capacity - 1 - bytesReceived;
            int requestBytes = remaining > 1024 ? 1024 : remaining;
            int read = NetworkSocketManager.Receive(handle, destination + bytesReceived, requestBytes, 50);
            if (read > 0)
            {
                bytesReceived += read;
                deadline = Kernel.ClockTicks + 150;
            }
            else
            {
                NetworkSocket* socket = NetworkSocketManager.Get(handle);
                if (socket == null || socket->State == NetworkSocketState.Closed ||
                    socket->State == NetworkSocketState.CloseWait || socket->State == NetworkSocketState.Error)
                    break;
            }
        }
        NetworkSocketManager.Close(handle);
        destination[bytesReceived] = 0;
        if (bytesReceived >= 12 && destination[0] == (byte)'H' && destination[1] == (byte)'T' &&
            destination[2] == (byte)'T' && destination[3] == (byte)'P' && destination[9] >= (byte)'0' &&
            destination[9] <= (byte)'9' && destination[10] >= (byte)'0' && destination[10] <= (byte)'9' &&
            destination[11] >= (byte)'0' && destination[11] <= (byte)'9')
        {
            statusCode = (destination[9] - (byte)'0') * 100 +
                (destination[10] - (byte)'0') * 10 + destination[11] - (byte)'0';
        }
        return bytesReceived > 0;
    }

    internal static bool HttpGetToBufferProxy(byte* proxyHost, int proxyHostLength, ushort proxyPort,
        byte* targetHost, int targetHostLength, byte* path, int pathLength, byte* destination, int capacity,
        out int bytesReceived, out int statusCode)
    {
        bytesReceived = 0;
        statusCode = 0;
        if (proxyHost == null || proxyHostLength <= 0 || proxyHostLength > 120 || proxyPort == 0 ||
            targetHost == null || targetHostLength <= 0 || targetHostLength > 120 || destination == null || capacity <= 0)
            return false;
        uint proxyAddress;
        if (!ResolveName(proxyHost, proxyHostLength, out proxyAddress, 300)) return false;
        int handle = NetworkSocketManager.Open(NetworkSocketType.Stream, IpProtocolTcp);
        if (handle < 0 || !NetworkSocketManager.Connect(handle, proxyAddress, proxyPort, 400))
        {
            if (handle >= 0) NetworkSocketManager.Close(handle);
            return false;
        }
        byte* request = stackalloc byte[768];
        int position = 0;
        AppendAscii(request, 768, ref position, "GET http://");
        for (int index = 0; index < targetHostLength && position < 740; index++) request[position++] = targetHost[index];
        if (path == null || pathLength <= 0) request[position++] = (byte)'/';
        else
        {
            if (path[0] != (byte)'/' && position < 740) request[position++] = (byte)'/';
            for (int index = 0; index < pathLength && position < 740; index++) request[position++] = path[index];
        }
        AppendAscii(request, 768, ref position, " HTTP/1.1\r\nHost: ");
        for (int index = 0; index < targetHostLength && position < 740; index++) request[position++] = targetHost[index];
        AppendAscii(request, 768, ref position,
            "\r\nProxy-Connection: close\r\nConnection: close\r\nAccept-Encoding: identity\r\nAccept: text/html,text/plain;q=0.9,*/*;q=0.1\r\nUser-Agent: DefenderBrowser/0.59\r\n\r\n");
        if (NetworkSocketManager.Send(handle, request, position) < 0)
        {
            NetworkSocketManager.Close(handle);
            return false;
        }
        ulong deadline = Kernel.ClockTicks + 800;
        while (Kernel.ClockTicks < deadline && bytesReceived < capacity - 1)
        {
            int remaining = capacity - 1 - bytesReceived;
            int requestBytes = remaining > 1024 ? 1024 : remaining;
            int read = NetworkSocketManager.Receive(handle, destination + bytesReceived, requestBytes, 50);
            if (read > 0)
            {
                bytesReceived += read;
                deadline = Kernel.ClockTicks + 150;
            }
            else
            {
                NetworkSocket* socket = NetworkSocketManager.Get(handle);
                if (socket == null || socket->State == NetworkSocketState.Closed ||
                    socket->State == NetworkSocketState.CloseWait || socket->State == NetworkSocketState.Error)
                    break;
            }
        }
        NetworkSocketManager.Close(handle);
        destination[bytesReceived] = 0;
        if (bytesReceived >= 12 && destination[0] == (byte)'H' && destination[1] == (byte)'T' &&
            destination[2] == (byte)'T' && destination[3] == (byte)'P' && destination[9] >= (byte)'0' &&
            destination[9] <= (byte)'9' && destination[10] >= (byte)'0' && destination[10] <= (byte)'9' &&
            destination[11] >= (byte)'0' && destination[11] <= (byte)'9')
        {
            statusCode = (destination[9] - (byte)'0') * 100 +
                (destination[10] - (byte)'0') * 10 + destination[11] - (byte)'0';
        }
        return bytesReceived > 0;
    }

    internal static bool QueryNetworkTime(byte* host, int hostLength, uint timeoutTicks)
    {
        if (host == null || hostLength <= 0) return false;
        uint address;
        if (!ResolveName(host, hostLength, out address, timeoutTicks))
        {
            Kernel.ConsoleWriteLine("ntp: name resolution failed");
            return false;
        }
        int handle = NetworkSocketManager.Open(NetworkSocketType.Datagram, IpProtocolUdp);
        if (handle < 0 || !NetworkSocketManager.Connect(handle, address, 123, timeoutTicks))
        {
            if (handle >= 0) NetworkSocketManager.Close(handle);
            Kernel.ConsoleWriteLine("ntp: UDP connection failed");
            return false;
        }
        byte* request = stackalloc byte[48];
        for (int index = 0; index < 48; index++) request[index] = 0;
        request[0] = 0x23; // LI=0, version=4, client mode.
        if (NetworkSocketManager.Send(handle, request, 48) != 48)
        {
            NetworkSocketManager.Close(handle);
            Kernel.ConsoleWriteLine("ntp: request send failed");
            return false;
        }
        byte* response = stackalloc byte[48];
        int read = NetworkSocketManager.Receive(handle, response, 48,
            timeoutTicks == 0 ? 300U : timeoutTicks);
        NetworkSocketManager.Close(handle);
        if (read < 48 || (response[0] & 7) != 4 || response[1] == 0)
        {
            Kernel.ConsoleWriteLine("ntp: invalid or timed-out response");
            return false;
        }
        ulong ntpSeconds = ReadNetwork32(response + 40);
        if (ntpSeconds < NtpToUnixEpochSeconds)
        {
            Kernel.ConsoleWriteLine("ntp: response predates the Unix epoch");
            return false;
        }
        Kernel.ConsoleWrite("NTP server ");
        PrintAddress(address);
        Kernel.ConsoleWrite(" Unix epoch seconds: ");
        Kernel.ConsoleWriteUnsigned(ntpSeconds - NtpToUnixEpochSeconds);
        Kernel.ConsoleWriteLine("");
        return true;
    }

    internal static void PrintStatus()
    {
        Kernel.ConsoleWriteLine("Ethernet interface: eth0");
        NetworkDeviceRuntime.PrintPciStatus();
        Kernel.ConsoleWrite("driver: "); Kernel.ConsoleWrite(NetworkDeviceRuntime.DeviceName); Kernel.ConsoleWrite("  link: ");
        Kernel.ConsoleWriteLine(LinkUp ? "UP" : "DOWN");
        Kernel.ConsoleWrite("MAC: "); PrintMac(Mac()); Kernel.ConsoleWriteLine("");
        Kernel.ConsoleWrite("IPv4: "); PrintAddress(s_address); Kernel.ConsoleWriteLine("");
        Kernel.ConsoleWrite("netmask: "); PrintAddress(s_netmask); Kernel.ConsoleWriteLine("");
        Kernel.ConsoleWrite("gateway: "); PrintAddress(s_gateway); Kernel.ConsoleWriteLine("");
        Kernel.ConsoleWrite("DNS: "); PrintAddress(s_dnsServer); Kernel.ConsoleWriteLine("");
        Kernel.ConsoleWrite("configuration: ");
        Kernel.ConsoleWriteLine(s_configurationSource switch
        {
            Ipv4ConfigurationSource.Dhcp => "DHCP",
            Ipv4ConfigurationSource.Static => "STATIC",
            Ipv4ConfigurationSource.Fallback => "STATIC-FALLBACK",
            _ => DhcpStateName
        });
        Kernel.ConsoleWrite("RX packets: "); Kernel.ConsoleWriteUnsigned(s_packetsReceived);
        Kernel.ConsoleWrite(" TX packets: "); Kernel.ConsoleWriteUnsigned(s_packetsTransmitted);
        Kernel.ConsoleWrite(" dropped: "); Kernel.ConsoleWriteUnsigned(s_packetsDropped);
        Kernel.ConsoleWriteLine("");
    }

    internal static void PrintRoutes()
    {
        Kernel.ConsoleWriteLine("DESTINATION       NETMASK           GATEWAY           IFACE");
        PrintAddress(s_address & s_netmask); Kernel.ConsoleWrite("  ");
        PrintAddress(s_netmask); Kernel.ConsoleWrite("  ");
        PrintAddress(0); Kernel.ConsoleWriteLine("  eth0");
        PrintAddress(0); Kernel.ConsoleWrite("  ");
        PrintAddress(0); Kernel.ConsoleWrite("  ");
        PrintAddress(s_gateway); Kernel.ConsoleWriteLine("  eth0");
    }

    internal static void PrintArpTable()
    {
        Kernel.ConsoleWriteLine("ADDRESS           MAC                 AGE");
        ArpCacheEntry* entries = ArpEntries();
        for (int index = 0; index < 16; index++)
        {
            ArpCacheEntry* entry = &entries[index];
            if (entry->Valid == 0) continue;
            PrintAddress(entry->Address);
            Kernel.ConsoleWrite("  ");
            PrintMac(entry->Mac);
            Kernel.ConsoleWrite("  ");
            Kernel.ConsoleWriteUnsigned(Kernel.ClockTicks - entry->LastUsedTick);
            Kernel.ConsoleWriteLine("");
        }
    }

    internal static void PrintAddress(uint address)
    {
        Kernel.ConsoleWriteUnsigned((address >> 24) & 0xFF);
        Kernel.ConsoleWriteByte((byte)'.');
        Kernel.ConsoleWriteUnsigned((address >> 16) & 0xFF);
        Kernel.ConsoleWriteByte((byte)'.');
        Kernel.ConsoleWriteUnsigned((address >> 8) & 0xFF);
        Kernel.ConsoleWriteByte((byte)'.');
        Kernel.ConsoleWriteUnsigned(address & 0xFF);
    }

    internal static bool TryParseAddress(byte* text, int length, out uint address)
    {
        address = 0;
        if (text == null || length <= 0 || length > 15) return false;
        uint result = 0;
        int component = 0;
        int digits = 0;
        int parts = 0;
        for (int index = 0; index <= length; index++)
        {
            byte value = index == length ? (byte)'.' : text[index];
            if (value == (byte)'.')
            {
                if (digits == 0 || component > 255 || parts >= 4) return false;
                result = (result << 8) | (uint)component;
                parts++;
                component = 0;
                digits = 0;
                continue;
            }
            if (value < (byte)'0' || value > (byte)'9' || digits >= 3) return false;
            component = component * 10 + value - (byte)'0';
            digits++;
        }
        if (parts != 4) return false;
        address = result;
        return true;
    }

    private static bool SaveConfiguration(bool dhcp, uint address, uint netmask, uint gateway, uint dns)
    {
        if (!StorageStack.IsMounted) return true;
        byte* buffer = stackalloc byte[4096];
        for (int index = 0; index < 4096; index++) buffer[index] = 0;
        int position = 0;
        AppendAscii(buffer, 4096, ref position, "DEFENDER-NETWORK-V2\r\nMODE=");
        AppendAscii(buffer, 4096, ref position, dhcp ? "DHCP" : "STATIC");
        AppendAscii(buffer, 4096, ref position, "\r\nADDRESS=");
        AppendAddress(buffer, 4096, ref position, address);
        AppendAscii(buffer, 4096, ref position, "\r\nNETMASK=");
        AppendAddress(buffer, 4096, ref position, netmask);
        AppendAscii(buffer, 4096, ref position, "\r\nGATEWAY=");
        AppendAddress(buffer, 4096, ref position, gateway);
        AppendAscii(buffer, 4096, ref position, "\r\nDNS=");
        AppendAddress(buffer, 4096, ref position, dns);
        AppendAscii(buffer, 4096, ref position, "\r\nFALLBACK_ADDRESS=");
        AppendAddress(buffer, 4096, ref position, s_fallbackAddress);
        AppendAscii(buffer, 4096, ref position, "\r\nFALLBACK_NETMASK=");
        AppendAddress(buffer, 4096, ref position, s_fallbackNetmask);
        AppendAscii(buffer, 4096, ref position, "\r\nFALLBACK_GATEWAY=");
        AppendAddress(buffer, 4096, ref position, s_fallbackGateway);
        AppendAscii(buffer, 4096, ref position, "\r\nFALLBACK_DNS=");
        AppendAddress(buffer, 4096, ref position, s_fallbackDns);
        AppendAscii(buffer, 4096, ref position, "\r\nHOSTNAME=");
        byte* hostName = stackalloc byte[SystemIdentityRuntime.MaximumComputerNameLength + 1];
        int hostNameLength = SystemIdentityRuntime.CopyComputerName(hostName,
            SystemIdentityRuntime.MaximumComputerNameLength + 1);
        for (int index = 0; index < hostNameLength && position < 4096; index++)
            buffer[position++] = hostName[index];
        AppendAscii(buffer, 4096, ref position, "\r\n");
        byte* path = stackalloc byte[32];
        int pathLength = CopyAscii(path, 32, "CONFIG/NETWORK.CFG");
        return StorageStack.WriteExistingFile(path, pathLength, buffer, 4096);
    }

    private static int ReadConfigValue(byte* config, int length, string key, byte* destination, int capacity)
    {
        if (config == null || destination == null || capacity <= 0) return 0;
        fixed (char* characters = key)
        {
            int keyLength = key.Length;
            int lineStart = 0;
            for (int index = 0; index <= length; index++)
            {
                bool end = index == length || config[index] == (byte)'\n' || config[index] == 0;
                if (!end) continue;
                int lineLength = index - lineStart;
                if (lineLength > 0 && config[lineStart + lineLength - 1] == (byte)'\r') lineLength--;
                if (lineLength > keyLength + 1 && config[lineStart + keyLength] == (byte)'=')
                {
                    bool match = true;
                    for (int character = 0; character < keyLength; character++)
                        if (ToUpper(config[lineStart + character]) != ToUpper((byte)characters[character])) match = false;
                    if (match)
                    {
                        int valueLength = lineLength - keyLength - 1;
                        if (valueLength >= capacity) valueLength = capacity - 1;
                        for (int character = 0; character < valueLength; character++)
                            destination[character] = config[lineStart + keyLength + 1 + character];
                        destination[valueLength] = 0;
                        return valueLength;
                    }
                }
                if (index == length || config[index] == 0) break;
                lineStart = index + 1;
            }
        }
        destination[0] = 0;
        return 0;
    }

    private static bool AsciiEquals(byte* value, int length, string expected)
    {
        fixed (char* characters = expected)
        {
            int expectedLength = expected.Length;
            if (length != expectedLength) return false;
            for (int index = 0; index < length; index++)
                if (ToUpper(value[index]) != ToUpper((byte)characters[index])) return false;
            return true;
        }
    }

    private static bool AsciiEndsWith(byte* value, int length, string suffix)
    {
        if (value == null || length <= 0) return false;
        fixed (char* characters = suffix)
        {
            int suffixLength = suffix.Length;
            if (suffixLength <= 0 || suffixLength > length) return false;
            int start = length - suffixLength;
            for (int index = 0; index < suffixLength; index++)
                if (ToUpper(value[start + index]) != ToUpper((byte)characters[index])) return false;
            return true;
        }
    }

    private static bool ContainsByte(byte* value, int length, byte wanted)
    {
        if (value == null || length <= 0) return false;
        for (int index = 0; index < length; index++) if (value[index] == wanted) return true;
        return false;
    }

    private static void AppendAddress(byte* destination, int capacity, ref int position, uint address)
    {
        AppendUnsigned(destination, capacity, ref position, (address >> 24) & 0xFF);
        if (position < capacity) destination[position++] = (byte)'.';
        AppendUnsigned(destination, capacity, ref position, (address >> 16) & 0xFF);
        if (position < capacity) destination[position++] = (byte)'.';
        AppendUnsigned(destination, capacity, ref position, (address >> 8) & 0xFF);
        if (position < capacity) destination[position++] = (byte)'.';
        AppendUnsigned(destination, capacity, ref position, address & 0xFF);
    }

    private static void AppendUnsigned(byte* destination, int capacity, ref int position, uint value)
    {
        byte* digits = stackalloc byte[10];
        int count = 0;
        do { digits[count++] = (byte)('0' + value % 10); value /= 10; } while (value != 0 && count < 10);
        while (count > 0 && position < capacity) destination[position++] = digits[--count];
    }

    private static int CopyAscii(byte* destination, int capacity, string value)
    {
        fixed (char* characters = value)
        {
            int length = value.Length;
            if (length >= capacity) length = capacity - 1;
            for (int index = 0; index < length; index++) destination[index] = (byte)characters[index];
            destination[length] = 0;
            return length;
        }
    }

    private static byte ToUpper(byte value) => value >= (byte)'a' && value <= (byte)'z' ? (byte)(value - 32) : value;

    private static void ProcessEthernet(byte* frame, int length)
    {
        if (frame == null || length < EthernetHeaderLength) { s_packetsDropped++; return; }
        ushort type = ReadNetwork16(frame + 12);
        if (type == EtherTypeArp) ProcessArp(frame, length);
        else if (type == EtherTypeIpv4) ProcessIpv4(frame, length);
        else if (type == EtherTypeIpv6) Ipv6NetworkStack.ProcessEthernet(frame, length);
        else if (type == AppleTalkRuntime.EtherTypeDdp || type == AppleTalkRuntime.EtherTypeAarp)
            AppleTalkRuntime.ProcessEthernet(type, frame, length);
    }

    private static void ProcessArp(byte* frame, int length)
    {
        if (length < 42) { s_packetsDropped++; return; }
        byte* arp = frame + EthernetHeaderLength;
        if (ReadNetwork16(arp) != 1 || ReadNetwork16(arp + 2) != EtherTypeIpv4 ||
            arp[4] != 6 || arp[5] != 4) return;
        ushort operation = ReadNetwork16(arp + 6);
        byte* senderMac = arp + 8;
        uint senderAddress = ReadNetwork32(arp + 14);
        uint targetAddress = ReadNetwork32(arp + 24);
        AddArp(senderAddress, senderMac);
        if (operation == 1 && s_configured && targetAddress == s_address)
        {
            fixed (byte* reply = s_transmitStorage.Bytes)
            {
                WriteEthernetHeader(reply, senderMac, Mac(), EtherTypeArp);
                byte* response = reply + EthernetHeaderLength;
                WriteNetwork16(response, 1);
                WriteNetwork16(response + 2, EtherTypeIpv4);
                response[4] = 6; response[5] = 4;
                WriteNetwork16(response + 6, 2);
                CopyMac(response + 8, Mac());
                WriteNetwork32(response + 14, s_address);
                CopyMac(response + 18, senderMac);
                WriteNetwork32(response + 24, senderAddress);
                SendFrame(reply, 42);
            }
        }
    }

    private static void ProcessIpv4(byte* frame, int length)
    {
        if (length < EthernetHeaderLength + Ipv4HeaderLength) { s_packetsDropped++; return; }
        byte* ip = frame + EthernetHeaderLength;
        if ((ip[0] >> 4) != 4) { s_packetsDropped++; return; }
        int headerLength = (ip[0] & 0x0F) * 4;
        if (headerLength < 20 || length < EthernetHeaderLength + headerLength) { s_packetsDropped++; return; }
        int totalLength = ReadNetwork16(ip + 2);
        if (totalLength < headerLength || EthernetHeaderLength + totalLength > length) { s_packetsDropped++; return; }
        ushort receivedChecksum = ReadNetwork16(ip + 10);
        WriteNetwork16(ip + 10, 0);
        ushort calculated = ComputeChecksum(ip, headerLength);
        WriteNetwork16(ip + 10, receivedChecksum);
        if (receivedChecksum != calculated) { s_packetsDropped++; return; }

        ushort fragmentField = ReadNetwork16(ip + 6);
        bool fragmented = (fragmentField & 0x3FFF) != 0;
        if (!fragmented)
        {
            ProcessIpv4Complete(frame, length, false);
            return;
        }

        byte* completedFrame;
        int completedLength;
        Ipv4ReassemblyStatus status = Ipv4ReassemblyRuntime.Accept(frame, length,
            out completedFrame, out completedLength);
        if (status == Ipv4ReassemblyStatus.Pending) return;
        if (status != Ipv4ReassemblyStatus.Complete) { s_packetsDropped++; return; }
        ProcessIpv4Complete(completedFrame, completedLength, true);
        Ipv4ReassemblyRuntime.Release(completedFrame);
    }

    private static void ProcessIpv4Complete(byte* frame, int length, bool wasFragmented)
    {
        if (frame == null || length < EthernetHeaderLength + Ipv4HeaderLength)
        { s_packetsDropped++; return; }
        byte* ip = frame + EthernetHeaderLength;
        int headerLength = (ip[0] & 0x0F) * 4;
        int totalLength = ReadNetwork16(ip + 2);
        if ((ip[0] >> 4) != 4 || headerLength < 20 || headerLength > 60 ||
            totalLength < headerLength || EthernetHeaderLength + totalLength > length)
        { s_packetsDropped++; return; }
        ushort receivedChecksum = ReadNetwork16(ip + 10);
        WriteNetwork16(ip + 10, 0);
        ushort calculated = ComputeChecksum(ip, headerLength);
        WriteNetwork16(ip + 10, receivedChecksum);
        if (receivedChecksum != calculated) { s_packetsDropped++; return; }

        uint sourceAddress = ReadNetwork32(ip + 12);
        uint destinationAddress = ReadNetwork32(ip + 16);
        byte protocol = ip[9];
        byte* payload = ip + headerLength;
        int payloadLength = totalLength - headerLength;
        if (!ValidateIpv4TransportChecksum(sourceAddress, destinationAddress,
            protocol, payload, payloadLength)) { s_packetsDropped++; return; }

        ushort sourcePort = 0;
        ushort destinationPort = 0;
        byte tcpFlags = 0;
        if ((protocol == IpProtocolTcp || protocol == IpProtocolUdp) && payloadLength >= 4)
        {
            sourcePort = ReadNetwork16(payload);
            destinationPort = ReadNetwork16(payload + 2);
            if (protocol == IpProtocolTcp && payloadLength >= 14) tcpFlags = payload[13];
        }
        NetworkPacketContext context = default;
        context.Family = NetworkProtocolFamily.IPv4;
        context.Chain = FirewallChain.PreRouting;
        context.Protocol = protocol;
        context.TcpFlags = tcpFlags;
        context.SourceAddress = sourceAddress;
        context.DestinationAddress = destinationAddress;
        context.SourcePort = sourcePort;
        context.DestinationPort = destinationPort;
        context.IncomingInterface = 2;
        context.PacketLength = totalLength;
        context.IsFragment = wasFragmented ? (byte)1 : (byte)0;
        FirewallVerdict preRouting = NetworkPolicyEngine.Evaluate(&context);
        if (preRouting != FirewallVerdict.Accept) { s_packetsDropped++; return; }

        bool local = !s_configured || context.DestinationAddress == s_address ||
            context.DestinationAddress == BroadcastAddress ||
            context.DestinationAddress == (s_address | ~s_netmask) ||
            context.DestinationAddress == MulticastDnsAddress ||
            context.DestinationAddress == LlmnrAddress;
        if (!local)
        {
            if (ip[8] <= 1 || !NetworkPolicyEngine.EvaluateForward(&context))
            { s_packetsDropped++; return; }
            ip[8]--;
            RewriteIpv4Packet(ip, headerLength, totalLength, &context);
            if (!ForwardIpv4Packet(frame, EthernetHeaderLength + totalLength,
                context.DestinationAddress)) s_packetsDropped++;
            return;
        }
        context.Chain = FirewallChain.Input;
        FirewallVerdict input = NetworkPolicyEngine.Evaluate(&context);
        if (input != FirewallVerdict.Accept)
        {
            if (input == FirewallVerdict.Reject) SendIpv4Reject(frame, ip, headerLength, totalLength, &context);
            s_packetsDropped++;
            return;
        }
        RewriteIpv4Packet(ip, headerLength, totalLength, &context);
        sourceAddress = context.SourceAddress;
        destinationAddress = context.DestinationAddress;
        sourcePort = context.SourcePort;
        destinationPort = context.DestinationPort;
        if ((protocol == IpProtocolTcp || protocol == IpProtocolUdp) && payloadLength >= 4)
        {
            WriteNetwork16(payload, sourcePort);
            WriteNetwork16(payload + 2, destinationPort);
        }
        if (protocol == IpProtocolIcmp) ProcessIcmp(frame, sourceAddress, destinationAddress, payload, payloadLength);
        else if (protocol == IpProtocolUdp) ProcessUdp(sourceAddress, destinationAddress, payload, payloadLength);
        else if (protocol == IpProtocolTcp) ProcessTcp(sourceAddress, destinationAddress, payload, payloadLength);
    }

    private static bool ValidateIpv4TransportChecksum(uint sourceAddress, uint destinationAddress,
        byte protocol, byte* payload, int length)
    {
        if (protocol == IpProtocolIcmp)
        {
            if (length < 4) return false;
            ushort received = ReadNetwork16(payload + 2);
            WriteNetwork16(payload + 2, 0);
            ushort checksum = ComputeChecksum(payload, length);
            WriteNetwork16(payload + 2, received);
            return received == checksum;
        }
        if (protocol == IpProtocolUdp)
        {
            if (length < 8) return false;
            int udpLength = ReadNetwork16(payload + 4);
            if (udpLength < 8 || udpLength > length) return false;
            ushort received = ReadNetwork16(payload + 6);
            if (received == 0) return true;
            WriteNetwork16(payload + 6, 0);
            ushort checksum = ComputeTransportChecksum(sourceAddress, destinationAddress,
                protocol, payload, udpLength);
            WriteNetwork16(payload + 6, received);
            return received == checksum;
        }
        if (protocol == IpProtocolTcp)
        {
            if (length < 20) return false;
            int headerLength = (payload[12] >> 4) * 4;
            if (headerLength < 20 || headerLength > length) return false;
            ushort received = ReadNetwork16(payload + 16);
            WriteNetwork16(payload + 16, 0);
            ushort checksum = ComputeTransportChecksum(sourceAddress, destinationAddress,
                protocol, payload, length);
            WriteNetwork16(payload + 16, received);
            return received == checksum;
        }
        return true;
    }

    private static void RewriteIpv4Packet(byte* ip, int headerLength, int totalLength,
        NetworkPacketContext* context)
    {
        WriteNetwork32(ip + 12, context->SourceAddress);
        WriteNetwork32(ip + 16, context->DestinationAddress);
        byte* transport = ip + headerLength;
        int transportLength = totalLength - headerLength;
        if ((context->Protocol == IpProtocolTcp || context->Protocol == IpProtocolUdp) && transportLength >= 8)
        {
            WriteNetwork16(transport, context->SourcePort);
            WriteNetwork16(transport + 2, context->DestinationPort);
            int checksumOffset = context->Protocol == IpProtocolTcp ? 16 : 6;
            if (transportLength > checksumOffset + 1)
            {
                WriteNetwork16(transport + checksumOffset, 0);
                ushort checksum = ComputeTransportChecksum(context->SourceAddress,
                    context->DestinationAddress, context->Protocol, transport, transportLength);
                if (context->Protocol == IpProtocolUdp && checksum == 0) checksum = 0xFFFF;
                WriteNetwork16(transport + checksumOffset, checksum);
            }
        }
        WriteNetwork16(ip + 10, 0);
        WriteNetwork16(ip + 10, ComputeChecksum(ip, headerLength));
    }

    private static bool ForwardIpv4Packet(byte* frame, int length, uint destinationAddress)
    {
        byte* destinationMac = stackalloc byte[6];
        if (!ResolveDestinationMac(destinationAddress, destinationMac, 80)) return false;
        CopyMac(frame, destinationMac);
        CopyMac(frame + 6, Mac());
        return SendFrame(frame, length);
    }

    private static void SendIpv4Reject(byte* requestFrame, byte* requestIp, int requestHeaderLength,
        int requestTotalLength, NetworkPacketContext* context)
    {
        if (!s_configured || context->SourceAddress == 0 || context->Protocol == IpProtocolIcmp) return;
        if (context->Protocol == IpProtocolTcp)
        {
            NetworkSocket temporary = default;
            temporary.Family = NetworkAddressFamily.IPv4;
            temporary.LocalAddress = context->DestinationAddress;
            temporary.RemoteAddress = context->SourceAddress;
            temporary.LocalPort = context->DestinationPort;
            temporary.RemotePort = context->SourcePort;
            temporary.SendSequence = 0;
            temporary.ReceiveSequence = 0;
            temporary.MaximumSegmentSize = 1360;
            SendTcpSegment(&temporary, 0x14, null, 0);
            return;
        }
        byte* destinationMac = requestFrame + 6;
        fixed (byte* reply = s_transmitStorage.Bytes)
        {
            int quotedLength = requestHeaderLength + 8;
            if (quotedLength > requestTotalLength) quotedLength = requestTotalLength;
            int icmpLength = 8 + quotedLength;
            int ipLength = Ipv4HeaderLength + icmpLength;
            WriteEthernetHeader(reply, destinationMac, Mac(), EtherTypeIpv4);
            WriteIpv4Header(reply + EthernetHeaderLength, ipLength, IpProtocolIcmp,
                s_address, context->SourceAddress);
            byte* icmp = reply + EthernetHeaderLength + Ipv4HeaderLength;
            for (int index = 0; index < icmpLength; index++) icmp[index] = 0;
            icmp[0] = 3; icmp[1] = 13;
            for (int index = 0; index < quotedLength; index++) icmp[8 + index] = requestIp[index];
            WriteNetwork16(icmp + 2, ComputeChecksum(icmp, icmpLength));
            SendFrame(reply, EthernetHeaderLength + ipLength);
        }
    }

    private static void ProcessIcmp(byte* frame, uint sourceAddress, uint destinationAddress,
        byte* icmp, int length)
    {
        if (length < 8) return;
        ushort received = ReadNetwork16(icmp + 2);
        WriteNetwork16(icmp + 2, 0);
        ushort calculated = ComputeChecksum(icmp, length);
        WriteNetwork16(icmp + 2, received);
        if (received != calculated) return;
        if (icmp[0] == 0 && ReadNetwork16(icmp + 4) == s_pingIdentifier &&
            ReadNetwork16(icmp + 6) == s_pingSequence && sourceAddress == s_pingReplyAddress)
        {
            s_pingReply = true;
            s_pingReplyTick = Kernel.ClockTicks;
            return;
        }
        if (icmp[0] != 8 || !s_configured || destinationAddress != s_address) return;
        byte* destinationMac = frame + 6;
        fixed (byte* reply = s_transmitStorage.Bytes)
        {
            int ipLength = Ipv4HeaderLength + length;
            WriteEthernetHeader(reply, destinationMac, Mac(), EtherTypeIpv4);
            WriteIpv4Header(reply + EthernetHeaderLength, ipLength, IpProtocolIcmp,
                s_address, sourceAddress);
            byte* response = reply + EthernetHeaderLength + Ipv4HeaderLength;
            for (int index = 0; index < length; index++) response[index] = icmp[index];
            response[0] = 0;
            WriteNetwork16(response + 2, 0);
            WriteNetwork16(response + 2, ComputeChecksum(response, length));
            SendFrame(reply, EthernetHeaderLength + ipLength);
        }
    }

    private static void ProcessUdp(uint sourceAddress, uint destinationAddress, byte* udp, int length)
    {
        if (length < 8) return;
        ushort sourcePort = ReadNetwork16(udp);
        ushort destinationPort = ReadNetwork16(udp + 2);
        int udpLength = ReadNetwork16(udp + 4);
        if (udpLength < 8 || udpLength > length) return;
        ushort checksum = ReadNetwork16(udp + 6);
        if (checksum != 0)
        {
            WriteNetwork16(udp + 6, 0);
            ushort calculated = ComputeTransportChecksum(sourceAddress, destinationAddress,
                IpProtocolUdp, udp, udpLength);
            WriteNetwork16(udp + 6, checksum);
            if (calculated != checksum) return;
        }
        byte* payload = udp + 8;
        int payloadLength = udpLength - 8;
        if (destinationPort == 68 && sourcePort == 67) ProcessDhcp(sourceAddress, payload, payloadLength);
        else if (sourcePort == 53 || sourcePort == 5353 || sourcePort == 5355)
            ProcessDns(payload, payloadLength, sourcePort);
        NetworkSocketManager.HandleUdp(sourceAddress, sourcePort, destinationAddress,
            destinationPort, payload, payloadLength);
    }

    private static void ProcessTcp(uint sourceAddress, uint destinationAddress, byte* tcp, int length)
    {
        if (length < 20) return;
        int headerLength = (tcp[12] >> 4) * 4;
        if (headerLength < 20 || headerLength > length) return;
        ushort received = ReadNetwork16(tcp + 16);
        WriteNetwork16(tcp + 16, 0);
        ushort calculated = ComputeTransportChecksum(sourceAddress, destinationAddress,
            IpProtocolTcp, tcp, length);
        WriteNetwork16(tcp + 16, received);
        if (received != calculated) return;
        NetworkSocketManager.HandleTcp(sourceAddress, ReadNetwork16(tcp), destinationAddress,
            ReadNetwork16(tcp + 2), ReadNetwork32(tcp + 4), ReadNetwork32(tcp + 8),
            ReadNetwork16(tcp + 14), tcp[13], tcp + headerLength, length - headerLength);
    }

    private static bool SendDhcpDiscover()
    {
        byte* payload = stackalloc byte[320];
        int length = BuildDhcpMessage(payload, 320, 1, 0, 0);
        if (length <= 0) return false;
        byte* broadcast = stackalloc byte[6];
        for (int index = 0; index < 6; index++) broadcast[index] = 0xFF;
        return SendUdpRaw(Mac(), broadcast, 0, BroadcastAddress, 68, 67, payload, length);
    }

    private static bool SendDhcpRequest()
    {
        byte* payload = stackalloc byte[320];
        int length = BuildDhcpMessage(payload, 320, 3, s_offeredAddress, s_offeredServer);
        if (length <= 0) return false;
        byte* broadcast = stackalloc byte[6];
        for (int index = 0; index < 6; index++) broadcast[index] = 0xFF;
        return SendUdpRaw(Mac(), broadcast, 0, BroadcastAddress, 68, 67, payload, length);
    }

    private static int BuildDhcpMessage(byte* payload, int capacity, byte messageType,
        uint requestedAddress, uint serverIdentifier)
    {
        if (payload == null || capacity < 300) return 0;
        for (int index = 0; index < capacity; index++) payload[index] = 0;
        payload[0] = 1;
        payload[1] = 1;
        payload[2] = 6;
        WriteNetwork32(payload + 4, s_dhcpTransaction);
        WriteNetwork16(payload + 10, 0x8000);
        CopyMac(payload + 28, Mac());
        payload[236] = 99; payload[237] = 130; payload[238] = 83; payload[239] = 99;
        int position = 240;
        payload[position++] = 53; payload[position++] = 1; payload[position++] = messageType;
        payload[position++] = 61; payload[position++] = 7; payload[position++] = 1;
        CopyMac(payload + position, Mac()); position += 6;
        byte* hostName = stackalloc byte[SystemIdentityRuntime.MaximumComputerNameLength + 1];
        int hostNameLength = SystemIdentityRuntime.CopyComputerName(hostName,
            SystemIdentityRuntime.MaximumComputerNameLength + 1);
        if (hostNameLength > 0)
        {
            payload[position++] = 12;
            payload[position++] = (byte)hostNameLength;
            for (int index = 0; index < hostNameLength; index++) payload[position++] = hostName[index];
        }
        payload[position++] = 55; payload[position++] = 6;
        payload[position++] = 1; payload[position++] = 3; payload[position++] = 6;
        payload[position++] = 15; payload[position++] = 51; payload[position++] = 54;
        payload[position++] = 57; payload[position++] = 2; payload[position++] = 0x02; payload[position++] = 0x40;
        if (requestedAddress != 0)
        {
            payload[position++] = 50; payload[position++] = 4;
            WriteNetwork32(payload + position, requestedAddress); position += 4;
        }
        if (serverIdentifier != 0)
        {
            payload[position++] = 54; payload[position++] = 4;
            WriteNetwork32(payload + position, serverIdentifier); position += 4;
        }
        payload[position++] = 255;
        while (position < 300 && position < capacity) payload[position++] = 0;
        return position;
    }

    private static void ProcessDhcp(uint sourceAddress, byte* payload, int length)
    {
        if (payload == null || length < 240 || payload[0] != 2 || payload[1] != 1 || payload[2] != 6 ||
            ReadNetwork32(payload + 4) != s_dhcpTransaction ||
            payload[236] != 99 || payload[237] != 130 || payload[238] != 83 || payload[239] != 99)
            return;
        byte* mac = Mac();
        for (int index = 0; index < 6; index++) if (payload[28 + index] != mac[index]) return;
        uint offeredAddress = ReadNetwork32(payload + 16);
        byte messageType = 0;
        uint mask = 0;
        uint gateway = 0;
        uint dns = 0;
        uint server = 0;
        uint lease = 0;
        int position = 240;
        while (position < length)
        {
            byte option = payload[position++];
            if (option == 0) continue;
            if (option == 255) break;
            if (position >= length) break;
            int optionLength = payload[position++];
            if (optionLength < 0 || position + optionLength > length) break;
            if (option == 53 && optionLength >= 1) messageType = payload[position];
            else if (option == 1 && optionLength >= 4) mask = ReadNetwork32(payload + position);
            else if (option == 3 && optionLength >= 4) gateway = ReadNetwork32(payload + position);
            else if (option == 6 && optionLength >= 4) dns = ReadNetwork32(payload + position);
            else if (option == 51 && optionLength >= 4) lease = ReadNetwork32(payload + position);
            else if (option == 54 && optionLength >= 4) server = ReadNetwork32(payload + position);
            position += optionLength;
        }
        if (messageType == 2 && s_dhcpState == DhcpClientState.Discovering && offeredAddress != 0)
        {
            s_offeredAddress = offeredAddress;
            s_offeredMask = mask == 0 ? 0xFFFFFF00U : mask;
            s_offeredGateway = gateway;
            s_offeredDns = dns;
            s_offeredServer = server != 0 ? server : sourceAddress;
            s_dhcpState = DhcpClientState.Offered;
            s_dhcpState = DhcpClientState.Requesting;
            if (!SendDhcpRequest())
            s_dhcpResendTick = Kernel.ClockTicks + 100;
        }
        else if (messageType == 5 &&
            (s_dhcpState == DhcpClientState.Requesting || s_dhcpState == DhcpClientState.Offered))
        {
            s_address = offeredAddress != 0 ? offeredAddress : s_offeredAddress;
            s_netmask = mask != 0 ? mask : s_offeredMask;
            s_gateway = gateway != 0 ? gateway : s_offeredGateway;
            s_dnsServer = dns != 0 ? dns : s_offeredDns;
            s_dhcpServer = server != 0 ? server : (s_offeredServer != 0 ? s_offeredServer : sourceAddress);
            s_leaseSeconds = lease;
            s_configured = s_address != 0 && s_netmask != 0;
            s_dhcpState = s_configured ? DhcpClientState.Bound : DhcpClientState.Failed;
            if (s_configured)
            {
                s_configurationSource = Ipv4ConfigurationSource.Dhcp;
                s_dhcpConsecutiveFailures = 0;
                NetworkPolicyEngine.ConfigureIpv4Interface(s_address, s_netmask, s_gateway);
                SendGratuitousArp();
            }
        }
        else if (messageType == 6)
        {
            FailDhcpAttempt();
        }
    }

    private static void ProcessDns(byte* payload, int length, ushort sourcePort)
    {
        if (payload == null || length < 12 || s_dnsQueryMode == DnsQueryMode.None) return;
        if ((s_dnsQueryMode == DnsQueryMode.Unicast && sourcePort != 53) ||
            (s_dnsQueryMode == DnsQueryMode.MulticastDns && sourcePort != 5353) ||
            (s_dnsQueryMode == DnsQueryMode.Llmnr && sourcePort != 5355)) return;
        ushort transaction = ReadNetwork16(payload);
        if (s_dnsQueryMode != DnsQueryMode.MulticastDns && transaction != s_dnsTransaction) return;
        ushort flags = ReadNetwork16(payload + 2);
        if ((flags & 0x8000) == 0 || (flags & 0x000F) != 0) return;
        int questions = ReadNetwork16(payload + 4);
        int answers = ReadNetwork16(payload + 6);
        int position = 12;
        for (int index = 0; index < questions; index++)
        {
            if (!SkipDnsName(payload, length, ref position) || position + 4 > length) return;
            position += 4;
        }
        for (int index = 0; index < answers; index++)
        {
            if (!SkipDnsName(payload, length, ref position) || position + 10 > length) return;
            ushort type = ReadNetwork16(payload + position);
            ushort klass = ReadNetwork16(payload + position + 2);
            int dataLength = ReadNetwork16(payload + position + 8);
            position += 10;
            if (position + dataLength > length) return;
            if (type == 1 && (klass & 0x7FFF) == 1 && dataLength == 4)
            {
                s_dnsResult = ReadNetwork32(payload + position);
                return;
            }
            position += dataLength;
        }
    }

    private static bool SkipDnsName(byte* payload, int length, ref int position)
    {
        int guard = 0;
        while (position < length && guard++ < 128)
        {
            byte value = payload[position++];
            if (value == 0) return true;
            if ((value & 0xC0) == 0xC0)
            {
                if (position >= length) return false;
                position++;
                return true;
            }
            if (value > 63 || position + value > length) return false;
            position += value;
        }
        return false;
    }

    private static bool SendUdpRaw(byte* sourceMac, byte* destinationMac, uint sourceAddress,
        uint destinationAddress, ushort sourcePort, ushort destinationPort, byte* payload, int payloadLength)
    {
        if (!s_initialized || sourceMac == null || destinationMac == null || payloadLength < 0 || payloadLength > 1400)
            return false;
        fixed (byte* frame = s_transmitStorage.Bytes)
        {
            int udpLength = 8 + payloadLength;
            int ipLength = Ipv4HeaderLength + udpLength;
            WriteEthernetHeader(frame, destinationMac, sourceMac, EtherTypeIpv4);
            WriteIpv4Header(frame + EthernetHeaderLength, ipLength, IpProtocolUdp,
                sourceAddress, destinationAddress);
            byte* udp = frame + EthernetHeaderLength + Ipv4HeaderLength;
            WriteNetwork16(udp, sourcePort);
            WriteNetwork16(udp + 2, destinationPort);
            WriteNetwork16(udp + 4, (ushort)udpLength);
            WriteNetwork16(udp + 6, 0);
            for (int index = 0; index < payloadLength; index++) udp[8 + index] = payload[index];
            ushort checksum = ComputeTransportChecksum(sourceAddress, destinationAddress,
                IpProtocolUdp, udp, udpLength);
            if (checksum == 0) checksum = 0xFFFF;
            WriteNetwork16(udp + 6, checksum);
            return SendFrame(frame, EthernetHeaderLength + ipLength);
        }
    }

    private static bool ResolveDestinationMac(uint destinationAddress, byte* destinationMac, uint timeoutTicks)
    {
        if (destinationMac == null) return false;
        if (destinationAddress == BroadcastAddress ||
            (s_configured && destinationAddress == (s_address | ~s_netmask)))
        {
            for (int index = 0; index < 6; index++) destinationMac[index] = 0xFF;
            return true;
        }
        if ((destinationAddress & 0xF0000000U) == 0xE0000000U)
        {
            destinationMac[0] = 0x01; destinationMac[1] = 0x00; destinationMac[2] = 0x5E;
            destinationMac[3] = (byte)((destinationAddress >> 16) & 0x7F);
            destinationMac[4] = (byte)(destinationAddress >> 8);
            destinationMac[5] = (byte)destinationAddress;
            return true;
        }
        if (!NetworkPolicyEngine.TryResolveIpv4Route(destinationAddress, out uint nextHop,
            out byte interfaceIndex) || interfaceIndex != 2 || nextHop == 0) return false;
        if (FindArp(nextHop, destinationMac)) return true;
        SendArpRequest(nextHop);
        ulong deadline = Kernel.ClockTicks + (timeoutTicks == 0 ? 100UL : timeoutTicks);
        ulong resend = Kernel.ClockTicks + 30;
        while (Kernel.ClockTicks < deadline)
        {
            Poll();
            if (FindArp(nextHop, destinationMac)) return true;
            if (Kernel.ClockTicks >= resend)
            {
                SendArpRequest(nextHop);
                resend = Kernel.ClockTicks + 30;
            }
            Kernel.WaitForInterrupt();
        }
        return false;
    }

    private static void SendArpRequest(uint address)
    {
        fixed (byte* frame = s_transmitStorage.Bytes)
        {
            byte* broadcast = stackalloc byte[6];
            for (int index = 0; index < 6; index++) broadcast[index] = 0xFF;
            WriteEthernetHeader(frame, broadcast, Mac(), EtherTypeArp);
            byte* arp = frame + EthernetHeaderLength;
            WriteNetwork16(arp, 1);
            WriteNetwork16(arp + 2, EtherTypeIpv4);
            arp[4] = 6; arp[5] = 4;
            WriteNetwork16(arp + 6, 1);
            CopyMac(arp + 8, Mac());
            WriteNetwork32(arp + 14, s_address);
            for (int index = 0; index < 6; index++) arp[18 + index] = 0;
            WriteNetwork32(arp + 24, address);
            SendFrame(frame, 42);
        }
    }

    private static void SendGratuitousArp()
    {
        if (!s_configured) return;
        fixed (byte* frame = s_transmitStorage.Bytes)
        {
            byte* broadcast = stackalloc byte[6];
            for (int index = 0; index < 6; index++) broadcast[index] = 0xFF;
            WriteEthernetHeader(frame, broadcast, Mac(), EtherTypeArp);
            byte* arp = frame + EthernetHeaderLength;
            WriteNetwork16(arp, 1);
            WriteNetwork16(arp + 2, EtherTypeIpv4);
            arp[4] = 6; arp[5] = 4;
            WriteNetwork16(arp + 6, 1);
            CopyMac(arp + 8, Mac());
            WriteNetwork32(arp + 14, s_address);
            for (int index = 0; index < 6; index++) arp[18 + index] = 0;
            WriteNetwork32(arp + 24, s_address);
            SendFrame(frame, 42);
        }
    }

    private static bool FindArp(uint address, byte* mac)
    {
        ArpCacheEntry* entries = ArpEntries();
        for (int index = 0; index < 16; index++)
        {
            ArpCacheEntry* entry = &entries[index];
            if (entry->Valid == 0 || entry->Address != address) continue;
            if (Kernel.ClockTicks - entry->LastUsedTick > 60000)
            {
                entry->Valid = 0;
                continue;
            }
            for (int byteIndex = 0; byteIndex < 6; byteIndex++) mac[byteIndex] = entry->Mac[byteIndex];
            entry->LastUsedTick = Kernel.ClockTicks;
            return true;
        }
        return false;
    }

    private static void AddArp(uint address, byte* mac)
    {
        if (address == 0 || mac == null) return;
        ArpCacheEntry* entries = ArpEntries();
        int slot = -1;
        ulong oldest = 0xFFFFFFFFFFFFFFFFUL;
        for (int index = 0; index < 16; index++)
        {
            ArpCacheEntry* entry = &entries[index];
            if (entry->Valid != 0 && entry->Address == address) { slot = index; break; }
            if (entry->Valid == 0) { slot = index; break; }
            if (entry->LastUsedTick < oldest) { oldest = entry->LastUsedTick; slot = index; }
        }
        if (slot < 0) return;
        ArpCacheEntry* target = &entries[slot];
        target->Address = address;
        target->LastUsedTick = Kernel.ClockTicks;
        target->Valid = 1;
        for (int index = 0; index < 6; index++) target->Mac[index] = mac[index];
    }

    private static void WriteEthernetHeader(byte* frame, byte* destinationMac, byte* sourceMac, ushort etherType)
    {
        CopyMac(frame, destinationMac);
        CopyMac(frame + 6, sourceMac);
        WriteNetwork16(frame + 12, etherType);
    }

    private static void WriteIpv4Header(byte* header, int totalLength, byte protocol,
        uint sourceAddress, uint destinationAddress)
    {
        for (int index = 0; index < Ipv4HeaderLength; index++) header[index] = 0;
        header[0] = 0x45;
        header[1] = 0;
        WriteNetwork16(header + 2, (ushort)totalLength);
        WriteNetwork16(header + 4, ++s_ipIdentification);
        WriteNetwork16(header + 6, 0x4000);
        header[8] = 64;
        header[9] = protocol;
        WriteNetwork32(header + 12, sourceAddress);
        WriteNetwork32(header + 16, destinationAddress);
        WriteNetwork16(header + 10, ComputeChecksum(header, Ipv4HeaderLength));
    }

    internal static bool CopyHardwareAddress(byte* destination)
    {
        if (destination == null || !s_initialized) return false;
        byte* source = Mac();
        for (int index = 0; index < 6; index++) destination[index] = source[index];
        return true;
    }

    internal static bool SendRawEthernet(byte* destinationMac, ushort etherType,
        byte* payload, int payloadLength)
    {
        if (destinationMac == null || payload == null || payloadLength < 0 ||
            payloadLength > 1500 || !s_initialized) return false;
        byte* frame = stackalloc byte[1514];
        WriteEthernetHeader(frame, destinationMac, Mac(), etherType);
        for (int index = 0; index < payloadLength; index++) frame[EthernetHeaderLength + index] = payload[index];
        return SendFrame(frame, EthernetHeaderLength + payloadLength);
    }

    private static bool SendFrame(byte* frame, int length)
    {
        bool sent = NetworkDeviceRuntime.Send(frame, length);
        if (sent) s_packetsTransmitted++;
        else s_packetsDropped++;
        return sent;
    }

    private static ushort ComputeTransportChecksum(uint sourceAddress, uint destinationAddress,
        byte protocol, byte* payload, int length)
    {
        uint sum = 0;
        sum += (sourceAddress >> 16) & 0xFFFF;
        sum += sourceAddress & 0xFFFF;
        sum += (destinationAddress >> 16) & 0xFFFF;
        sum += destinationAddress & 0xFFFF;
        sum += protocol;
        sum += (uint)length;
        return ComputeChecksumWithSeed(payload, length, sum);
    }

    private static ushort ComputeChecksum(byte* data, int length) => ComputeChecksumWithSeed(data, length, 0);

    private static ushort ComputeChecksumWithSeed(byte* data, int length, uint sum)
    {
        int index = 0;
        while (index + 1 < length)
        {
            sum += (uint)((data[index] << 8) | data[index + 1]);
            index += 2;
        }
        if (index < length) sum += (uint)(data[index] << 8);
        while ((sum >> 16) != 0) sum = (sum & 0xFFFF) + (sum >> 16);
        return (ushort)~sum;
    }

    private static void PrintMac(byte* mac)
    {
        if (mac == null) { Kernel.ConsoleWrite("00:00:00:00:00:00"); return; }
        for (int index = 0; index < 6; index++)
        {
            if (index != 0) Kernel.ConsoleWriteByte((byte)':');
            Kernel.ConsoleWriteHexWidth(mac[index], 2);
        }
    }

    private static byte* Mac()
    {
        fixed (byte* mac = s_macStorage.Bytes) return mac;
    }

    private static ArpCacheEntry* ArpEntries()
    {
        fixed (byte* bytes = s_arpStorage.Bytes) return (ArpCacheEntry*)bytes;
    }

    private static void CopyMac(byte* destination, byte* source)
    {
        for (int index = 0; index < 6; index++) destination[index] = source[index];
    }

    private static ushort ReadNetwork16(byte* data) => (ushort)((data[0] << 8) | data[1]);
    private static uint ReadNetwork32(byte* data) =>
        ((uint)data[0] << 24) | ((uint)data[1] << 16) | ((uint)data[2] << 8) | data[3];
    private static void WriteNetwork16(byte* data, ushort value)
    {
        data[0] = (byte)(value >> 8);
        data[1] = (byte)value;
    }
    private static void WriteNetwork32(byte* data, uint value)
    {
        data[0] = (byte)(value >> 24);
        data[1] = (byte)(value >> 16);
        data[2] = (byte)(value >> 8);
        data[3] = (byte)value;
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
}
