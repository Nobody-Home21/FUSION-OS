using System.Runtime.InteropServices;

[StructLayout(LayoutKind.Sequential, Pack = 1)]
internal struct VirtioGpuMemoryEntry
{
    internal ulong Address;
    internal uint Length;
    internal uint Padding;
}

[StructLayout(LayoutKind.Sequential, Pack = 1)]
internal struct VirtioGpuAttachBacking
{
    internal VirtioGpuControlHeader Header;
    internal uint ResourceId;
    internal uint EntryCount;
    internal VirtioGpuMemoryEntry Entry;
}

[StructLayout(LayoutKind.Sequential, Pack = 1)]
internal struct VirtioGpuCursorPosition
{
    internal uint ScanoutId;
    internal uint X;
    internal uint Y;
    internal uint Padding;
}

[StructLayout(LayoutKind.Sequential, Pack = 1)]
internal struct VirtioGpuUpdateCursor
{
    internal VirtioGpuControlHeader Header;
    internal VirtioGpuCursorPosition Position;
    internal uint ResourceId;
    internal uint HotX;
    internal uint HotY;
    internal uint Padding;
}

internal static unsafe class VirtioGpuCertifiedQueueRuntime
{
    private const byte StatusAcknowledge = 1;
    private const byte StatusDriver = 2;
    private const byte StatusDriverOk = 4;
    private const byte StatusFeaturesOk = 8;
    private const byte StatusFailed = 128;
    private const ushort DescriptorNext = 1;
    private const ushort DescriptorWrite = 2;
    private const uint FeatureVersion1Bit = 0;
    private const uint ResponseOkNoData = 0x1100;
    private const uint ResponseOkDisplayInfo = 0x1101;
    private const uint CommandGetDisplayInfo = 0x0100;
    private const uint CommandResourceAttachBacking = 0x0106;
    private const uint CommandUpdateCursor = 0x0300;
    private const uint CommandMoveCursor = 0x0301;
    private const int MaximumQueueSize = 128;
    private const int RequestBytes = 1024;
    private const int ResponseOffset = 2048;
    private const ulong CompletionTimeoutTicks = 250;

    private unsafe struct Queue
    {
        internal ushort Index;
        internal ushort Size;
        internal ushort LastUsed;
        internal ushort NotifyOffset;
        internal byte* Ring;
        internal ulong RingPhysical;
        internal int RingPages;
        internal VirtQueueDescriptor* Descriptors;
        internal ushort* Available;
        internal ushort* Used;
        internal byte* Io;
        internal ulong IoPhysical;
        internal KernelMutex Mutex;
    }

    private static byte* s_common;
    private static byte* s_notify;
    private static uint s_notifyMultiplier;
    private static Queue s_control;
    private static Queue s_cursor;
    private static bool s_ready;
    private static ulong s_completedFence;
    private static uint s_resetCount;
    private static KernelMutex s_fenceMutex;

    internal static bool Ready => s_ready;
    internal static ulong CompletedFence => s_completedFence;
    internal static uint ResetCount => s_resetCount;

    internal static bool Activate(VirtioPciPortability.Layout* layout)
    {
        Shutdown();
        if (layout == null || layout->Common == null || layout->Notify == null || layout->NotifyMultiplier == 0)
            return false;
        s_common = layout->Common; s_notify = layout->Notify; s_notifyMultiplier = layout->NotifyMultiplier;
        Write8(20, 0);
        for (int spin = 0; spin < 10000 && Read8(20) != 0; spin++) Pause();
        if (Read8(20) != 0) return false;
        Write8(20, StatusAcknowledge | StatusDriver);
        Write32(0, 1); uint highFeatures = Read32(4);
        if ((highFeatures & (1U << (int)FeatureVersion1Bit)) == 0) return Fail();
        Write32(8, 0); Write32(12, 0);
        Write32(8, 1); Write32(12, 1U << (int)FeatureVersion1Bit);
        Write8(20, (byte)(StatusAcknowledge | StatusDriver | StatusFeaturesOk));
        if ((Read8(20) & StatusFeaturesOk) == 0) return Fail();
        fixed (Queue* control = &s_control)
        fixed (Queue* cursor = &s_cursor)
        {
            if (!PrepareQueue(0, control) || !PrepareQueue(1, cursor)) return Fail();
            Write8(20, (byte)(StatusAcknowledge | StatusDriver | StatusFeaturesOk | StatusDriverOk));
            if ((Read8(20) & StatusFailed) != 0) return Fail();
            VirtioGpuControlHeader query = default; query.Type = CommandGetDisplayInfo;
            uint responseType;
            if (!Exchange(control, (byte*)&query, sizeof(VirtioGpuControlHeader), &responseType) ||
                responseType != ResponseOkDisplayInfo) return Fail();
        }
        s_ready = true;
        return true;
    }

    internal static bool AttachBacking(uint resourceId, ulong physical, uint bytes, ulong fence)
    {
        if (!s_ready || resourceId == 0 || physical == 0 || bytes == 0) return false;
        VirtioGpuAttachBacking command = default;
        command.Header.Type = CommandResourceAttachBacking;
        command.Header.Flags = fence == 0 ? 0U : 1U;
        command.Header.FenceId = fence;
        command.ResourceId = resourceId; command.EntryCount = 1;
        command.Entry.Address = physical; command.Entry.Length = bytes;
        uint response;
        bool ok;
        fixed (Queue* control = &s_control)
            ok = Exchange(control, (byte*)&command, sizeof(VirtioGpuAttachBacking), &response) &&
                response == ResponseOkNoData;
        if (ok && fence != 0) RecordCompletedFence(fence);
        return ok;
    }

    internal static bool SubmitControl(void* command, int commandBytes, ulong fence)
    {
        if (!s_ready || command == null || commandBytes < sizeof(VirtioGpuControlHeader) || commandBytes > RequestBytes)
            return false;
        uint response;
        bool ok;
        fixed (Queue* control = &s_control)
            ok = Exchange(control, (byte*)command, commandBytes, &response) &&
                (response == ResponseOkNoData || response == ResponseOkDisplayInfo);
        if (ok && fence != 0) RecordCompletedFence(fence);
        return ok;
    }

    internal static bool UpdateCursor(uint scanout, uint resourceId, uint x, uint y, uint hotX, uint hotY,
        ulong fence, bool moveOnly)
    {
        if (!s_ready || scanout >= 16 || (!moveOnly && resourceId == 0)) return false;
        VirtioGpuUpdateCursor command = default;
        command.Header.Type = moveOnly ? CommandMoveCursor : CommandUpdateCursor;
        command.Header.Flags = fence == 0 ? 0U : 1U;
        command.Header.FenceId = fence;
        command.Position.ScanoutId = scanout; command.Position.X = x; command.Position.Y = y;
        command.ResourceId = resourceId; command.HotX = hotX; command.HotY = hotY;
        uint response;
        bool ok;
        fixed (Queue* cursor = &s_cursor)
            ok = Exchange(cursor, (byte*)&command, sizeof(VirtioGpuUpdateCursor), &response) &&
                response == ResponseOkNoData;
        if (ok && fence != 0) RecordCompletedFence(fence);
        return ok;
    }

    internal static bool ResetAndRecover(VirtioPciPortability.Layout* layout)
    {
        s_resetCount++;
        return Activate(layout);
    }

    internal static void Shutdown()
    {
        s_ready = false;
        if (s_common != null) Write8(20, 0);
        fixed (Queue* cursor = &s_cursor)
        fixed (Queue* control = &s_control)
        {
            ReleaseQueue(cursor);
            ReleaseQueue(control);
        }
        s_common = null; s_notify = null; s_notifyMultiplier = 0;
    }

    private static bool PrepareQueue(ushort index, Queue* queue)
    {
        Write16(22, index);
        ushort offered = Read16(24);
        if (offered < 4) return false;
        ushort size = offered > MaximumQueueSize ? (ushort)MaximumQueueSize : offered;
        int descriptorBytes = size * sizeof(VirtQueueDescriptor);
        int availableBytes = 6 + size * 2;
        int usedBytes = 6 + size * 8;
        int total = Align4096(descriptorBytes) + Align4096(availableBytes) + Align4096(usedBytes);
        int pages = total / 4096;
        ulong physical;
        byte* ring = (byte*)DmaAllocator.AllocatePages(pages, out physical);
        ulong ioPhysical;
        byte* io = (byte*)DmaAllocator.AllocatePages(1, out ioPhysical);
        if (ring == null || io == null)
        {
            if (ring != null) DmaAllocator.FreePages(physical, pages);
            if (io != null) DmaAllocator.FreePages(ioPhysical, 1);
            return false;
        }
        queue->Index = index; queue->Size = size; queue->Ring = ring; queue->RingPhysical = physical;
        queue->RingPages = pages; queue->Descriptors = (VirtQueueDescriptor*)ring;
        queue->Available = (ushort*)(ring + Align4096(descriptorBytes));
        queue->Used = (ushort*)(ring + Align4096(descriptorBytes) + Align4096(availableBytes));
        queue->Io = io; queue->IoPhysical = ioPhysical; queue->LastUsed = 0;
        queue->NotifyOffset = Read16(30);
        Write16(24, size); Write64(32, physical);
        Write64(40, physical + (ulong)((byte*)queue->Available - ring));
        Write64(48, physical + (ulong)((byte*)queue->Used - ring));
        Write16(28, 1);
        return Read16(28) == 1;
    }

    private static bool Exchange(Queue* queue, byte* command, int commandBytes, uint* responseType)
    {
        if (queue == null || queue->Ring == null || queue->Io == null || command == null || responseType == null)
            return false;
        queue->Mutex.Acquire();
        for (int i = 0; i < 4096; i++) queue->Io[i] = 0;
        for (int i = 0; i < commandBytes; i++) queue->Io[i] = command[i];
        queue->Descriptors[0].Address = queue->IoPhysical;
        queue->Descriptors[0].Length = (uint)commandBytes;
        queue->Descriptors[0].Flags = DescriptorNext;
        queue->Descriptors[0].Next = 1;
        queue->Descriptors[1].Address = queue->IoPhysical + ResponseOffset;
        queue->Descriptors[1].Length = RequestBytes;
        queue->Descriptors[1].Flags = DescriptorWrite;
        queue->Descriptors[1].Next = 0;
        ushort* available = queue->Available;
        ushort availableIndex = available[1];
        available[2 + (availableIndex % queue->Size)] = 0;
        MemoryBarrier(); available[1] = (ushort)(availableIndex + 1); MemoryBarrier();
        WriteDevice16((ushort*)(s_notify + queue->NotifyOffset * s_notifyMultiplier), queue->Index);
        ulong started = Kernel.ClockTicks;
        ushort* used = queue->Used;
        ushort observed = ReadDevice16(used + 1);
        while (observed == queue->LastUsed && Kernel.ClockTicks - started < CompletionTimeoutTicks)
        {
            Pause();
            observed = ReadDevice16(used + 1);
        }
        if (observed == queue->LastUsed || (ushort)(observed - queue->LastUsed) != 1)
        {
            queue->Mutex.Release(); s_ready = false; return false;
        }
        uint usedSlot = (uint)(queue->LastUsed % queue->Size);
        byte* usedElement = (byte*)(used + 2) + usedSlot * 8U;
        uint descriptorId = ReadDevice32((uint*)usedElement);
        uint responseBytes = ReadDevice32((uint*)(usedElement + 4));
        if (descriptorId != 0 || responseBytes < sizeof(VirtioGpuControlHeader) || responseBytes > RequestBytes)
        {
            queue->Mutex.Release(); s_ready = false; return false;
        }
        queue->LastUsed = observed;
        MemoryBarrier();
        byte* response = queue->Io + ResponseOffset;
        VirtioGpuControlHeader* requestHeader = (VirtioGpuControlHeader*)command;
        VirtioGpuControlHeader* responseHeader = (VirtioGpuControlHeader*)response;
        if ((requestHeader->Flags & 1U) != 0 &&
            (((responseHeader->Flags & 1U) == 0) || responseHeader->FenceId != requestHeader->FenceId))
        {
            queue->Mutex.Release(); s_ready = false; return false;
        }
        *responseType = responseHeader->Type;
        queue->Mutex.Release();
        return true;
    }

    private static void RecordCompletedFence(ulong fence)
    {
        s_fenceMutex.Acquire();
        if (fence > s_completedFence) s_completedFence = fence;
        s_fenceMutex.Release();
    }

    private static bool Fail(){ if(s_common!=null)Write8(20,(byte)(Read8(20)|StatusFailed)); Shutdown(); return false; }
    private static void ReleaseQueue(Queue* queue){ if(queue->IoPhysical!=0)DmaAllocator.FreePages(queue->IoPhysical,1); if(queue->RingPhysical!=0)DmaAllocator.FreePages(queue->RingPhysical,queue->RingPages); *queue=default; }
    private static int Align4096(int value)=>(value+4095)&~4095;

    private static void Pause()
    {
        if (SpinLock.CpuPauseThunk != null) SpinLock.CpuPauseThunk();
    }

    private static void MemoryBarrier() => Kernel.PortOut8(0x80, 0);

    private static byte Read8(int offset) => ReadDevice8(s_common + offset);
    private static ushort Read16(int offset) => ReadDevice16((ushort*)(s_common + offset));
    private static uint Read32(int offset) => ReadDevice32((uint*)(s_common + offset));
    private static void Write8(int offset, byte value) => WriteDevice8(s_common + offset, value);
    private static void Write16(int offset, ushort value) => WriteDevice16((ushort*)(s_common + offset), value);
    private static void Write32(int offset, uint value) => WriteDevice32((uint*)(s_common + offset), value);
    private static void Write64(int offset, ulong value) => WriteDevice64((ulong*)(s_common + offset), value);

    // C# does not support C-style volatile-qualified pointer casts. Keep MMIO
    // and device-owned ring accesses explicit and bracket them with the
    // kernel's I/O serialization barrier so NativeAOT cannot fold or reorder
    // these operations across the device notification/completion boundary.
    private static byte ReadDevice8(byte* address)
    {
        MemoryBarrier();
        byte value = *address;
        MemoryBarrier();
        return value;
    }

    private static ushort ReadDevice16(ushort* address)
    {
        MemoryBarrier();
        ushort value = *address;
        MemoryBarrier();
        return value;
    }

    private static uint ReadDevice32(uint* address)
    {
        MemoryBarrier();
        uint value = *address;
        MemoryBarrier();
        return value;
    }

    private static void WriteDevice8(byte* address, byte value)
    {
        MemoryBarrier();
        *address = value;
        MemoryBarrier();
    }

    private static void WriteDevice16(ushort* address, ushort value)
    {
        MemoryBarrier();
        *address = value;
        MemoryBarrier();
    }

    private static void WriteDevice32(uint* address, uint value)
    {
        MemoryBarrier();
        *address = value;
        MemoryBarrier();
    }

    private static void WriteDevice64(ulong* address, ulong value)
    {
        MemoryBarrier();
        *address = value;
        MemoryBarrier();
    }
}

internal static unsafe class VmwareSvgaFifoRuntime
{
    private const uint RegisterId = 0;
    private const uint RegisterEnable = 1;
    private const uint RegisterWidth = 2;
    private const uint RegisterHeight = 3;
    private const uint RegisterBitsPerPixel = 7;
    private const uint RegisterFramebufferStart = 13;
    private const uint RegisterFramebufferSize = 15;
    private const uint RegisterCapabilities = 17;
    private const uint RegisterFifoStart = 18;
    private const uint RegisterFifoSize = 19;
    private const uint RegisterSync = 21;
    private const uint RegisterBusy = 22;
    private const uint SvgaId2 = 0x90000002U;
    private const uint FifoMin = 0;
    private const uint FifoMax = 1;
    private const uint FifoNext = 2;
    private const uint FifoStop = 3;
    private const uint CommandUpdate = 1;
    private static ushort s_ioBase;
    private static uint* s_fifo;
    private static uint s_fifoBytes;
    private static bool s_ready;
    private static KernelMutex s_mutex;
    internal static bool Ready => s_ready;

    internal static bool Activate(VmwarePciPortability.Layout* layout, uint width, uint height)
    {
        s_ready = false;
        if (layout == null || layout->IoBase == 0 || layout->FifoBase == 0 || layout->FifoLength < 4096 ||
            layout->FifoLength > 0xFFFFFFFFUL) return false;
        s_ioBase = layout->IoBase;
        WriteRegister(RegisterId, SvgaId2);
        if (ReadRegister(RegisterId) != SvgaId2) return false;
        WriteRegister(RegisterWidth, width);
        WriteRegister(RegisterHeight, height);
        WriteRegister(RegisterBitsPerPixel, 32);
        uint reportedStart = ReadRegister(RegisterFifoStart);
        uint reportedSize = ReadRegister(RegisterFifoSize);
        ulong selectedStart = layout->FifoBase;
        ulong selectedSize = layout->FifoLength;
        if (reportedStart != 0 && reportedSize >= 4096)
        {
            selectedStart = reportedStart;
            selectedSize = reportedSize;
        }
        if (selectedStart == 0 || selectedSize < 4096 || selectedSize > 0xFFFFFFFFUL) return false;
        s_fifo = (uint*)(nuint)selectedStart;
        s_fifoBytes = (uint)selectedSize;
        s_fifo[FifoMin] = 16;
        s_fifo[FifoMax] = s_fifoBytes;
        s_fifo[FifoNext] = 16;
        s_fifo[FifoStop] = 16;
        MemoryBarrier();
        WriteRegister(RegisterEnable, 1);
        s_ready = ReadRegister(RegisterEnable) != 0;
        return s_ready;
    }

    internal static bool Update(uint x, uint y, uint width, uint height)
    {
        if (!s_ready || width == 0 || height == 0) return false;
        s_mutex.Acquire();
        bool ok = ReserveAndWrite(CommandUpdate, x, y, width, height);
        if (ok)
        {
            WriteRegister(RegisterSync, 1);
            ulong started = Kernel.ClockTicks;
            while (ReadRegister(RegisterBusy) != 0 && Kernel.ClockTicks - started < 250) Pause();
            ok = ReadRegister(RegisterBusy) == 0;
        }
        s_mutex.Release();
        if (!ok) s_ready = false;
        return ok;
    }

    private static bool ReserveAndWrite(uint a, uint b, uint c, uint d, uint e)
    {
        uint next = s_fifo[FifoNext], stop = s_fifo[FifoStop], min = s_fifo[FifoMin], max = s_fifo[FifoMax];
        if (!VmwareSvgaRuntime.ValidateFifo(min, max, next, stop) || max > s_fifoBytes) return false;
        const uint required = 20;
        uint free = next >= stop ? (max - next) + (stop - min) : stop - next;
        if (free <= required) return false;
        uint* values = stackalloc uint[5] { a, b, c, d, e };
        for (int i = 0; i < 5; i++)
        {
            *(uint*)((byte*)s_fifo + next) = values[i];
            next += 4;
            if (next >= max) next = min;
        }
        MemoryBarrier();
        s_fifo[FifoNext] = next;
        return true;
    }

    private static uint ReadRegister(uint index)
    {
        Kernel.PortOut32(s_ioBase, index);
        return Kernel.PortIn32((ushort)(s_ioBase + 1));
    }

    private static void WriteRegister(uint index, uint value)
    {
        Kernel.PortOut32(s_ioBase, index);
        Kernel.PortOut32((ushort)(s_ioBase + 1), value);
    }

    private static void Pause()
    {
        if (SpinLock.CpuPauseThunk != null) SpinLock.CpuPauseThunk();
    }

    private static void MemoryBarrier() => Kernel.PortOut8(0x80, 0);
}
