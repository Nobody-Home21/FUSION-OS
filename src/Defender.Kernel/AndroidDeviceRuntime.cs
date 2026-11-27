using System;
using System.Runtime.InteropServices;

// Bounded in-kernel Android compatibility devices. The implementation exposes
// the Binder protocol used by 64-bit Bionic/libbinder, including isolated
// binder, hwbinder and vndbinder contexts, transaction/reply routing, object
// handle translation, thread-pool control and ashmem-backed shared memory.
internal static unsafe class AndroidDeviceRuntime
{
    internal const ulong BinderMappingBytes = 1024UL * 1024UL;

    private const int MaximumHandles = 96;
    private const int MaximumMessages = 64;
    private const int MaximumMappings = 512;
    private const int MaximumPayloadBytes = 4096;
    private const int MaximumOffsetsBytes = 512;
    private const int BinderProtocolVersion = 8;
    private const int MaximumBinderThreads = 64;
    private const ulong MaximumAshmemBytes = 64UL * 1024UL * 1024UL;

    private const uint BrTransaction = 0x80407202U;
    private const uint BrReply = 0x80407203U;
    private const uint BrTransactionComplete = 0x00007206U;
    private const uint BrNoop = 0x0000720CU;
    private const uint BrSpawnLooper = 0x0000720DU;

    private const uint BinderTypeBinder = 0x73622A85U;
    private const uint BinderTypeWeakBinder = 0x77622A85U;
    private const uint BinderTypeHandle = 0x73682A85U;
    private const uint BinderTypeWeakHandle = 0x77682A85U;
    private const uint BinderTypeFd = 0x66642A85U;

    [StructLayout(LayoutKind.Sequential)]
    private struct BinderEndpoint
    {
        internal byte Used;
        internal LinuxPseudoFileKind Kind;
        internal ushort MaximumThreads;
        internal int OwnerProcessId;
        internal uint OwnerUserId;
        internal byte IsContextManager;
        internal byte LooperRegistered;
        internal byte CompletionPending;
        internal byte SpawnRequested;
        internal ulong UserMapping;
        internal ulong PhysicalMapping;
        internal ulong MappingLength;
        internal ulong AllocationCursor;
        internal int PendingSenderHandle;
        internal uint PendingTransactionCode;
        internal ulong PendingTargetPointer;
        internal ulong PendingTargetCookie;
    }

    [StructLayout(LayoutKind.Sequential)]
    private unsafe struct BinderMessage
    {
        internal byte Used;
        internal byte IsReply;
        internal ushort Reserved;
        internal int SourceHandle;
        internal int TargetHandle;
        internal int SenderProcessId;
        internal uint SenderUserId;
        internal uint Code;
        internal uint Flags;
        internal uint DataLength;
        internal uint OffsetsLength;
        internal ulong TargetPointer;
        internal ulong TargetCookie;
        internal fixed byte Data[MaximumPayloadBytes];
        internal fixed byte Offsets[MaximumOffsetsBytes];
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct BinderHandleMapping
    {
        internal byte Used;
        internal byte Weak;
        internal ushort Reserved;
        internal int RecipientHandle;
        internal uint ObjectHandle;
        internal int OwnerHandle;
        internal ulong BinderPointer;
        internal ulong BinderCookie;
    }

    [StructLayout(LayoutKind.Sequential)]
    private unsafe struct AshmemState
    {
        internal byte Used;
        internal byte Purged;
        internal ushort Reserved;
        internal ulong Size;
        internal ulong ProtectionMask;
        internal fixed byte Name[256];
    }

    private static BinderEndpoint* s_endpoints;
    private static BinderMessage* s_messages;
    private static BinderHandleMapping* s_mappings;
    private static AshmemState* s_ashmem;
    private static SpinLock s_guard;

    internal static void Open(int handle, UserProcess* process, LinuxPseudoFileKind kind)
    {
        if (handle < 0 || handle >= MaximumHandles || process == null) return;
        EnsureStorage();
        s_guard.Enter();
        if (LinuxPseudoFileRuntime.IsBinder(kind) && s_endpoints != null)
        {
            BinderEndpoint* endpoint = &s_endpoints[handle];
            *endpoint = default;
            endpoint->Used = 1;
            endpoint->Kind = kind;
            endpoint->MaximumThreads = 15;
            endpoint->OwnerProcessId = process->ProcessId;
            endpoint->OwnerUserId = process->EffectiveUserId;
            endpoint->PendingSenderHandle = -1;
        }
        else if (kind == LinuxPseudoFileKind.Ashmem && s_ashmem != null)
        {
            AshmemState* state = &s_ashmem[handle];
            *state = default;
            state->Used = 1;
            state->ProtectionMask = 7;
        }
        s_guard.Exit();
    }

    internal static void Close(int handle, LinuxPseudoFileKind kind)
    {
        if (handle < 0 || handle >= MaximumHandles) return;
        EnsureStorage();
        s_guard.Enter();
        if (LinuxPseudoFileRuntime.IsBinder(kind) && s_endpoints != null)
        {
            s_endpoints[handle] = default;
            for (int index = 0; index < MaximumMessages; index++)
                if (s_messages[index].Used != 0 &&
                    (s_messages[index].SourceHandle == handle || s_messages[index].TargetHandle == handle))
                    s_messages[index] = default;
            for (int index = 0; index < MaximumMappings; index++)
                if (s_mappings[index].Used != 0 &&
                    (s_mappings[index].RecipientHandle == handle || s_mappings[index].OwnerHandle == handle))
                    s_mappings[index] = default;
        }
        else if (kind == LinuxPseudoFileKind.Ashmem && s_ashmem != null)
            s_ashmem[handle] = default;
        s_guard.Exit();
    }

    internal static void Mapped(int handle, UserProcess* process, ulong userAddress,
        ulong physicalAddress, ulong length)
    {
        if (handle < 0 || handle >= MaximumHandles || process == null || userAddress == 0 ||
            physicalAddress == 0 || length == 0) return;
        EnsureStorage();
        s_guard.Enter();
        BinderEndpoint* endpoint = Endpoint(handle);
        if (endpoint != null && endpoint->OwnerProcessId == process->ProcessId)
        {
            endpoint->UserMapping = userAddress;
            endpoint->PhysicalMapping = physicalAddress;
            endpoint->MappingLength = length;
            endpoint->AllocationCursor = 0;
        }
        s_guard.Exit();
    }

    internal static long Ioctl(UserProcess* process, int descriptor, ulong request,
        ulong argumentPointer, out bool handled)
    {
        handled = false;
        if (process == null || !LinuxPseudoFileRuntime.TryGetDevice(process, descriptor,
            out int handle, out LinuxPseudoFileKind kind)) return -9;
        handled = true;
        if (kind == LinuxPseudoFileKind.Ashmem)
            return AshmemIoctl(process, descriptor, handle, request, argumentPointer);
        if (!LinuxPseudoFileRuntime.IsBinder(kind)) return -25;
        return BinderIoctl(process, handle, kind, request, argumentPointer);
    }

    private static long AshmemIoctl(UserProcess* process, int descriptor, int handle,
        ulong request, ulong argumentPointer)
    {
        EnsureStorage();
        AshmemState* state = Ashmem(handle);
        if (state == null) return -9;
        uint number = (uint)request & 0xFFFFU;
        if (number == 0x7701U) // ASHMEM_SET_NAME
        {
            byte* name = stackalloc byte[256];
            if (argumentPointer == 0 || !UserMemoryAccess.CopyFromUser(process, name,
                argumentPointer, 256)) return -14;
            int terminator = -1;
            for (int index = 0; index < 256; index++)
            {
                if (name[index] == 0) { terminator = index; break; }
                if (name[index] < 0x20 || name[index] == 0x7F) return -22;
            }
            if (terminator < 0) return -22;
            s_guard.Enter();
            for (int index = 0; index < 256; index++) state->Name[index] = name[index];
            s_guard.Exit();
            return 0;
        }
        if (number == 0x7703U) // ASHMEM_SET_SIZE
        {
            ulong size;
            if (argumentPointer == 0 || !UserMemoryAccess.CopyFromUser(process, &size,
                argumentPointer, (nuint)sizeof(ulong))) return -14;
            if (size > MaximumAshmemBytes || !LinuxPseudoFileRuntime.SetDeviceLength(process,
                descriptor, size)) return size > MaximumAshmemBytes ? -27 : -12;
            s_guard.Enter();
            state->Size = size;
            state->Purged = 0;
            s_guard.Exit();
            return 0;
        }
        if (number == 0x7704U) return state->Size > long.MaxValue ? -75 : (long)state->Size;
        if (number == 0x7705U) // ASHMEM_SET_PROT_MASK
        {
            ulong mask;
            if (argumentPointer == 0 || !UserMemoryAccess.CopyFromUser(process, &mask,
                argumentPointer, (nuint)sizeof(ulong))) return -14;
            if ((mask & ~7UL) != 0 || (mask | state->ProtectionMask) != state->ProtectionMask) return -22;
            state->ProtectionMask = mask;
            return 0;
        }
        if (number == 0x7706U) return (long)state->ProtectionMask;
        if (number == 0x7707U || number == 0x7708U) return 0; // PIN / UNPIN
        if (number == 0x7709U) return state->Purged != 0 ? 1 : 0;
        if (number == 0x770AU) return 0; // privileged purge-all is deliberately non-destructive
        return -25;
    }

    private static long BinderIoctl(UserProcess* process, int handle, LinuxPseudoFileKind kind,
        ulong request, ulong argumentPointer)
    {
        EnsureStorage();
        BinderEndpoint* endpoint = Endpoint(handle);
        if (endpoint == null || endpoint->OwnerProcessId != process->ProcessId || endpoint->Kind != kind)
            return -9;
        uint number = (uint)request & 0xFFFFU;
        if (number == 0x6209U) // BINDER_VERSION
        {
            int version = BinderProtocolVersion;
            return argumentPointer != 0 && UserMemoryAccess.CopyToUser(process, argumentPointer,
                &version, 4) ? 0 : -14;
        }
        if (number == 0x6205U) // BINDER_SET_MAX_THREADS
        {
            uint maximum;
            if (argumentPointer == 0 || !UserMemoryAccess.CopyFromUser(process, &maximum,
                argumentPointer, 4)) return -14;
            if (maximum == 0 || maximum > MaximumBinderThreads) return -22;
            endpoint->MaximumThreads = (ushort)maximum;
            return 0;
        }
        if (number == 0x6207U || number == 0x620BU) // context manager / extended
        {
            if (process->EffectiveUserId != 0 && process->SandboxRole != ChromiumProcessRole.AndroidRuntimeService)
                return -13;
            s_guard.Enter();
            BinderEndpoint* existing = FindContextManager(kind);
            if (existing != null && existing != endpoint)
            {
                s_guard.Exit();
                return -16;
            }
            endpoint->IsContextManager = 1;
            s_guard.Exit();
            return 0;
        }
        if (number == 0x6208U) // BINDER_THREAD_EXIT
        {
            endpoint->LooperRegistered = 0;
            return 0;
        }
        if (number == 0x6201U) // BINDER_WRITE_READ
            return BinderWriteRead(process, handle, endpoint, argumentPointer);
        // Accepted modern control ioctls: one-way spam detection, freezer info,
        // extended error, node debug information and feature probes.
        if (number == 0x6210U || number == 0x620CU || number == 0x620DU ||
            number == 0x620EU || number == 0x620FU) return 0;
        return -25;
    }

    private static long BinderWriteRead(UserProcess* process, int handle,
        BinderEndpoint* endpoint, ulong argumentPointer)
    {
        if (argumentPointer == 0) return -14;
        ulong* control = stackalloc ulong[6];
        if (!UserMemoryAccess.CopyFromUser(process, control, argumentPointer, 48)) return -14;
        ulong writeSize = control[0];
        ulong writeBuffer = control[2];
        ulong readSize = control[3];
        ulong readBuffer = control[5];
        if (writeSize > 1024UL * 1024UL || readSize > 1024UL * 1024UL ||
            (writeSize != 0 && writeBuffer == 0) || (readSize != 0 && readBuffer == 0)) return -22;

        ulong writeConsumed = 0;
        long consumed = ConsumeBinderCommands(process, handle, endpoint, writeBuffer,
            writeSize, out writeConsumed);
        if (consumed < 0) return consumed;

        ulong readConsumed = 0;
        if (readSize != 0)
        {
            ulong deadline = Kernel.ClockTicks + 300UL;
            while (readConsumed == 0)
            {
                long produced = ProduceBinderCommands(process, handle, endpoint, readBuffer,
                    readSize, out readConsumed);
                if (produced < 0) return produced;
                if (readConsumed != 0 || Kernel.ClockTicks >= deadline) break;
                Kernel.WaitForInterrupt();
            }
        }
        control[1] = writeConsumed;
        control[4] = readConsumed;
        return UserMemoryAccess.CopyToUser(process, argumentPointer, control, 48) ? 0 : -14;
    }

    private static long ConsumeBinderCommands(UserProcess* process, int sourceHandle,
        BinderEndpoint* endpoint, ulong buffer, ulong length, out ulong consumed)
    {
        consumed = 0;
        byte* transaction = stackalloc byte[64];
        while (consumed < length)
        {
            if (length - consumed < 4) return -22;
            uint command;
            if (!UserMemoryAccess.CopyFromUser(process, &command, buffer + consumed, 4)) return -14;
            consumed += 4;
            uint number = command & 0xFFFFU;
            uint payloadSize = (command >> 16) & 0x3FFFU;
            if (payloadSize > length - consumed) return -22;
            if (number == 0x6300U || number == 0x6301U) // BC_TRANSACTION / BC_REPLY
            {
                if (payloadSize < 64) return -22;
                if (!UserMemoryAccess.CopyFromUser(process, transaction, buffer + consumed, 64)) return -14;
                long result = EnqueueTransaction(process, sourceHandle, endpoint,
                    number == 0x6301U, transaction);
                if (result < 0) return result;
                endpoint->CompletionPending = 1;
            }
            else if (number == 0x630BU || number == 0x630CU) // register / enter looper
                endpoint->LooperRegistered = 1;
            else if (number == 0x630DU) endpoint->LooperRegistered = 0;
            else if (number == 0x6303U || number == 0x6304U || number == 0x6305U ||
                number == 0x6306U || number == 0x6307U || number == 0x6308U ||
                number == 0x6309U || number == 0x630AU || number == 0x630EU ||
                number == 0x630FU || number == 0x6310U)
            {
                // Lifetime/death-notification commands are consumed. Object
                // mappings are retained until the endpoint closes.
            }
            else return -22;
            consumed += payloadSize;
        }
        return 0;
    }

    private static long EnqueueTransaction(UserProcess* process, int sourceHandle,
        BinderEndpoint* source, bool reply, byte* transaction)
    {
        ulong rawTarget = Read64(transaction + 0);
        ulong targetCookie = Read64(transaction + 8);
        uint code = Read32(transaction + 16);
        uint flags = Read32(transaction + 20);
        ulong dataSize = Read64(transaction + 32);
        ulong offsetsSize = Read64(transaction + 40);
        ulong dataPointer = Read64(transaction + 48);
        ulong offsetsPointer = Read64(transaction + 56);
        if (dataSize > MaximumPayloadBytes || offsetsSize > MaximumOffsetsBytes ||
            (offsetsSize & 7UL) != 0 || (dataSize != 0 && dataPointer == 0) ||
            (offsetsSize != 0 && offsetsPointer == 0)) return -90;

        int targetHandle = -1;
        ulong targetPointer = 0;
        if (reply)
        {
            targetHandle = source->PendingSenderHandle;
            targetPointer = source->PendingTargetPointer;
            targetCookie = source->PendingTargetCookie;
            if (targetHandle < 0) return -22;
            source->PendingSenderHandle = -1;
        }
        else if ((uint)rawTarget == 0)
        {
            BinderEndpoint* manager = FindContextManager(source->Kind);
            if (manager == null) return -111;
            targetHandle = (int)(manager - s_endpoints);
        }
        else
        {
            BinderHandleMapping* mapping = FindMapping(sourceHandle, (uint)rawTarget);
            if (mapping == null) return -9;
            targetHandle = mapping->OwnerHandle;
            targetPointer = mapping->BinderPointer;
            targetCookie = mapping->BinderCookie;
        }
        BinderEndpoint* target = Endpoint(targetHandle);
        if (target == null || target->Kind != source->Kind) return -107;

        byte* data = stackalloc byte[MaximumPayloadBytes];
        byte* offsets = stackalloc byte[MaximumOffsetsBytes];
        if (dataSize != 0 && !UserMemoryAccess.CopyFromUser(process, data, dataPointer, (nuint)dataSize))
            return -14;
        if (offsetsSize != 0 && !UserMemoryAccess.CopyFromUser(process, offsets, offsetsPointer,
            (nuint)offsetsSize)) return -14;
        if (!TranslateBinderObjects(sourceHandle, targetHandle, data, (uint)dataSize,
            offsets, (uint)offsetsSize)) return -95;

        s_guard.Enter();
        int slot = -1;
        for (int index = 0; index < MaximumMessages; index++)
            if (s_messages[index].Used == 0) { slot = index; break; }
        if (slot < 0)
        {
            s_guard.Exit();
            return -11;
        }
        BinderMessage* message = &s_messages[slot];
        *message = default;
        message->Used = 1;
        message->IsReply = reply ? (byte)1 : (byte)0;
        message->SourceHandle = sourceHandle;
        message->TargetHandle = targetHandle;
        message->SenderProcessId = process->ProcessId;
        message->SenderUserId = process->EffectiveUserId;
        message->Code = code;
        message->Flags = flags;
        message->DataLength = (uint)dataSize;
        message->OffsetsLength = (uint)offsetsSize;
        message->TargetPointer = targetPointer;
        message->TargetCookie = targetCookie;
        for (uint index = 0; index < dataSize; index++) message->Data[index] = data[index];
        for (uint index = 0; index < offsetsSize; index++) message->Offsets[index] = offsets[index];
        s_guard.Exit();
        return 0;
    }

    private static long ProduceBinderCommands(UserProcess* process, int handle,
        BinderEndpoint* endpoint, ulong destination, ulong capacity, out ulong produced)
    {
        produced = 0;
        if (capacity < 4) return 0;
        if (endpoint->CompletionPending != 0)
        {
            uint complete = BrTransactionComplete;
            if (!UserMemoryAccess.CopyToUser(process, destination, &complete, 4)) return -14;
            endpoint->CompletionPending = 0;
            produced = 4;
            return 0;
        }

        if (capacity < 68 || endpoint->UserMapping == 0 || endpoint->PhysicalMapping == 0 ||
            endpoint->MappingLength < 4096) return -12;
        byte* localData = stackalloc byte[MaximumPayloadBytes];
        byte* localOffsets = stackalloc byte[MaximumOffsetsBytes];
        byte isReply = 0;
        int sourceHandle = -1;
        int senderProcessId = 0;
        uint senderUserId = 0;
        uint code = 0;
        uint flags = 0;
        uint dataLength = 0;
        uint offsetsLength = 0;
        ulong targetPointer = 0;
        ulong targetCookie = 0;

        s_guard.Enter();
        int slot = -1;
        for (int index = 0; index < MaximumMessages; index++)
            if (s_messages[index].Used != 0 && s_messages[index].TargetHandle == handle)
            { slot = index; break; }
        if (slot < 0)
        {
            bool spawn = endpoint->SpawnRequested != 0;
            endpoint->SpawnRequested = 0;
            s_guard.Exit();
            if (spawn)
            {
                uint command = BrSpawnLooper;
                if (!UserMemoryAccess.CopyToUser(process, destination, &command, 4)) return -14;
                produced = 4;
            }
            return 0;
        }
        BinderMessage* queued = &s_messages[slot];
        isReply = queued->IsReply;
        sourceHandle = queued->SourceHandle;
        senderProcessId = queued->SenderProcessId;
        senderUserId = queued->SenderUserId;
        code = queued->Code;
        flags = queued->Flags;
        dataLength = queued->DataLength;
        offsetsLength = queued->OffsetsLength;
        targetPointer = queued->TargetPointer;
        targetCookie = queued->TargetCookie;
        for (uint index = 0; index < dataLength; index++) localData[index] = queued->Data[index];
        for (uint index = 0; index < offsetsLength; index++) localOffsets[index] = queued->Offsets[index];
        *queued = default;
        s_guard.Exit();

        ulong dataOffset = Align8(endpoint->AllocationCursor);
        ulong required = Align8(dataLength) + Align8(offsetsLength);
        if (required > endpoint->MappingLength) return -90;
        if (dataOffset > endpoint->MappingLength - required) dataOffset = 0;
        ulong offsetsOffset = dataOffset + Align8(dataLength);
        byte* dataTarget = (byte*)(endpoint->PhysicalMapping + dataOffset);
        byte* offsetsTarget = (byte*)(endpoint->PhysicalMapping + offsetsOffset);
        for (uint index = 0; index < dataLength; index++) dataTarget[index] = localData[index];
        for (uint index = 0; index < offsetsLength; index++) offsetsTarget[index] = localOffsets[index];
        endpoint->AllocationCursor = offsetsOffset + Align8(offsetsLength);

        byte* output = stackalloc byte[68];
        for (int index = 0; index < 68; index++) output[index] = 0;
        Write32(output, isReply != 0 ? BrReply : BrTransaction);
        Write64(output + 4, targetPointer);
        Write64(output + 12, targetCookie);
        Write32(output + 20, code);
        Write32(output + 24, flags);
        Write32(output + 28, (uint)senderProcessId);
        Write32(output + 32, senderUserId);
        Write64(output + 36, dataLength);
        Write64(output + 44, offsetsLength);
        Write64(output + 52, endpoint->UserMapping + dataOffset);
        Write64(output + 60, endpoint->UserMapping + offsetsOffset);
        if (!UserMemoryAccess.CopyToUser(process, destination, output, 68)) return -14;
        if (isReply == 0)
        {
            endpoint->PendingSenderHandle = sourceHandle;
            endpoint->PendingTransactionCode = code;
            endpoint->PendingTargetPointer = targetPointer;
            endpoint->PendingTargetCookie = targetCookie;
        }
        produced = 68;
        return 0;
    }

    private static bool TranslateBinderObjects(int sourceHandle, int targetHandle, byte* data,
        uint dataLength, byte* offsets, uint offsetsLength)
    {
        for (uint position = 0; position < offsetsLength; position += 8)
        {
            ulong offset = Read64(offsets + position);
            if (offset > dataLength || dataLength - offset < 24) return false;
            byte* item = data + offset;
            uint type = Read32(item);
            if (type == BinderTypeFd) return false;
            if (type == BinderTypeBinder || type == BinderTypeWeakBinder)
            {
                ulong binder = Read64(item + 8);
                ulong cookie = Read64(item + 16);
                uint handle = InstallMapping(targetHandle, sourceHandle, binder, cookie,
                    type == BinderTypeWeakBinder);
                if (handle == 0) return false;
                Write32(item, type == BinderTypeWeakBinder ? BinderTypeWeakHandle : BinderTypeHandle);
                Write64(item + 8, handle);
                Write64(item + 16, 0);
            }
            else if (type == BinderTypeHandle || type == BinderTypeWeakHandle)
            {
                uint sourceObject = (uint)Read64(item + 8);
                BinderHandleMapping* source = FindMapping(sourceHandle, sourceObject);
                if (source == null) return false;
                uint handle = InstallMapping(targetHandle, source->OwnerHandle,
                    source->BinderPointer, source->BinderCookie, type == BinderTypeWeakHandle);
                if (handle == 0) return false;
                Write64(item + 8, handle);
            }
        }
        return true;
    }

    private static uint InstallMapping(int recipientHandle, int ownerHandle, ulong binder,
        ulong cookie, bool weak)
    {
        s_guard.Enter();
        uint highest = 0;
        int free = -1;
        for (int index = 0; index < MaximumMappings; index++)
        {
            BinderHandleMapping* mapping = &s_mappings[index];
            if (mapping->Used == 0) { if (free < 0) free = index; continue; }
            if (mapping->RecipientHandle != recipientHandle) continue;
            if (mapping->ObjectHandle > highest) highest = mapping->ObjectHandle;
            if (mapping->OwnerHandle == ownerHandle && mapping->BinderPointer == binder &&
                mapping->BinderCookie == cookie && mapping->Weak == (weak ? 1 : 0))
            {
                uint existing = mapping->ObjectHandle;
                s_guard.Exit();
                return existing;
            }
        }
        if (free < 0 || highest == uint.MaxValue)
        {
            s_guard.Exit();
            return 0;
        }
        BinderHandleMapping* created = &s_mappings[free];
        *created = default;
        created->Used = 1;
        created->Weak = weak ? (byte)1 : (byte)0;
        created->RecipientHandle = recipientHandle;
        created->ObjectHandle = highest + 1;
        created->OwnerHandle = ownerHandle;
        created->BinderPointer = binder;
        created->BinderCookie = cookie;
        uint result = created->ObjectHandle;
        s_guard.Exit();
        return result;
    }

    private static BinderHandleMapping* FindMapping(int recipientHandle, uint objectHandle)
    {
        if (s_mappings == null || objectHandle == 0) return null;
        for (int index = 0; index < MaximumMappings; index++)
        {
            BinderHandleMapping* mapping = &s_mappings[index];
            if (mapping->Used != 0 && mapping->RecipientHandle == recipientHandle &&
                mapping->ObjectHandle == objectHandle) return mapping;
        }
        return null;
    }

    private static BinderEndpoint* FindContextManager(LinuxPseudoFileKind kind)
    {
        if (s_endpoints == null) return null;
        for (int index = 0; index < MaximumHandles; index++)
            if (s_endpoints[index].Used != 0 && s_endpoints[index].Kind == kind &&
                s_endpoints[index].IsContextManager != 0) return &s_endpoints[index];
        return null;
    }

    private static BinderEndpoint* Endpoint(int handle)
    {
        return s_endpoints == null || handle < 0 || handle >= MaximumHandles ||
            s_endpoints[handle].Used == 0 ? null : &s_endpoints[handle];
    }

    private static AshmemState* Ashmem(int handle)
    {
        return s_ashmem == null || handle < 0 || handle >= MaximumHandles ||
            s_ashmem[handle].Used == 0 ? null : &s_ashmem[handle];
    }

    private static void EnsureStorage()
    {
        if (s_endpoints != null && s_messages != null && s_mappings != null && s_ashmem != null) return;
        s_guard.Enter();
        if (s_endpoints == null)
        {
            s_endpoints = (BinderEndpoint*)Kernel.AllocateKernelMemory(
                (nuint)(MaximumHandles * sizeof(BinderEndpoint)), 16);
            if (s_endpoints != null)
                for (int index = 0; index < MaximumHandles; index++) s_endpoints[index] = default;
        }
        if (s_messages == null)
        {
            s_messages = (BinderMessage*)Kernel.AllocateKernelMemory(
                (nuint)(MaximumMessages * sizeof(BinderMessage)), 16);
            if (s_messages != null)
                for (int index = 0; index < MaximumMessages; index++) s_messages[index] = default;
        }
        if (s_mappings == null)
        {
            s_mappings = (BinderHandleMapping*)Kernel.AllocateKernelMemory(
                (nuint)(MaximumMappings * sizeof(BinderHandleMapping)), 16);
            if (s_mappings != null)
                for (int index = 0; index < MaximumMappings; index++) s_mappings[index] = default;
        }
        if (s_ashmem == null)
        {
            s_ashmem = (AshmemState*)Kernel.AllocateKernelMemory(
                (nuint)(MaximumHandles * sizeof(AshmemState)), 16);
            if (s_ashmem != null)
                for (int index = 0; index < MaximumHandles; index++) s_ashmem[index] = default;
        }
        s_guard.Exit();
    }

    private static ulong Align8(ulong value) => (value + 7UL) & ~7UL;
    private static uint Read32(byte* value) => (uint)(value[0] | value[1] << 8 |
        value[2] << 16 | value[3] << 24);
    private static ulong Read64(byte* value)
    {
        ulong result = 0;
        for (int index = 0; index < 8; index++) result |= (ulong)value[index] << (index * 8);
        return result;
    }
    private static void Write32(byte* value, uint number)
    {
        for (int index = 0; index < 4; index++) value[index] = (byte)(number >> (index * 8));
    }
    private static void Write64(byte* value, ulong number)
    {
        for (int index = 0; index < 8; index++) value[index] = (byte)(number >> (index * 8));
    }
}
