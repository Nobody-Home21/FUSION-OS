using System.Runtime.InteropServices;

internal enum DefenderExtendedGraphicsObjectKind : byte
{
    None = 0,
    D3D9 = 1,
    D3D9Device = 2,
    D3D10Device = 3,
    D3D12Device = 4,
    D3D12Queue = 5,
    D3D12CommandList = 6,
    ShaderBlob = 7,
    D2DFactory = 8,
    DWriteFactory = 9,
    XAudioEngine = 10,
    DirectDraw = 11
}

[StructLayout(LayoutKind.Sequential)]
internal unsafe struct DefenderExtendedGraphicsObject
{
    internal ulong UserPointer;
    internal int ProcessId;
    internal uint ReferenceCount;
    internal DefenderExtendedGraphicsObjectKind Kind;
    internal uint GraphicsContext;
    internal ulong DataPointer;
    internal uint DataBytes;
    internal uint ClearColor;
}

[StructLayout(LayoutKind.Sequential)]
internal unsafe struct DefenderGraphicsProviderRequest
{
    internal UserProcess* Process;
    internal DefenderWin32ProcessState* State;
    internal uint Api;
    internal ulong Argument1;
    internal ulong Argument2;
    internal ulong Argument3;
    internal ulong Argument4;
    internal ulong Output;
}

internal static unsafe class DefenderWin32ExtendedGraphicsRuntime
{
    private const int MaximumObjects = 192;
    private const uint DefaultWidth = 800;
    private const uint DefaultHeight = 600;
    private const int ErrorOutOfMemory = unchecked((int)0x8007000E);
    private const int ErrorInvalidArgument = unchecked((int)0x80070057);
    private const int ErrorUnsupported = unchecked((int)0x887A0004);
    private static DefenderExtendedGraphicsObject* s_objects;
    private static bool s_initialized;

    internal static long Direct3DCreate9(UserProcess* process, DefenderWin32ProcessState* state, ulong sdkVersion)
    {
        _ = sdkVersion;
        if (TryProvider(process, state, 9, 0, 0, 0, 0, 0, out long provider)) return provider;
        uint context = CreateContext(process, DefenderGraphicsApi.Direct3D9, DefaultWidth, DefaultHeight);
        if (context == 0) return 0;
        return unchecked((long)CreateObject(process, state, DefenderExtendedGraphicsObjectKind.D3D9, context, 32));
    }

    internal static long D3D9CreateDevice(UserProcess* process, DefenderWin32ProcessState* state,
        ulong self, ulong adapter, ulong deviceType, ulong focusWindow, ulong behaviorFlags, ulong stackPointer)
    {
        _ = adapter; _ = deviceType; _ = focusWindow; _ = behaviorFlags;
        DefenderExtendedGraphicsObject* root = Find(process, self);
        if (root == null || root->Kind != DefenderExtendedGraphicsObjectKind.D3D9) return ErrorInvalidArgument;
        ulong presentation = DefenderWin32SystemCallDispatcher.ReadStackArgument(process, stackPointer, 6);
        ulong output = DefenderWin32SystemCallDispatcher.ReadStackArgument(process, stackPointer, 7);
        uint width = DefaultWidth, height = DefaultHeight;
        ReadPresentationSize(process, presentation, ref width, ref height);
        uint context = CreateContext(process, DefenderGraphicsApi.Direct3D9, width, height);
        if (context == 0) return ErrorUnsupported;
        ulong device = CreateObject(process, state, DefenderExtendedGraphicsObjectKind.D3D9Device, context, 128);
        return device != 0 && output != 0 && UserAddressSpaceManager.WriteUserUInt64(process, output, device) ? 0 : ErrorOutOfMemory;
    }

    internal static long D3D9Present(UserProcess* process, ulong self)
    { return PresentObject(process, self); }

    internal static long D3D9Clear(UserProcess* process, ulong self, ulong count, ulong rectangles,
        ulong flags, ulong color, ulong depth, ulong stencil)
    {
        _ = count; _ = rectangles; _ = flags; _ = depth; _ = stencil;
        DefenderExtendedGraphicsObject* device = Find(process, self);
        if (device == null || device->Kind != DefenderExtendedGraphicsObjectKind.D3D9Device) return ErrorInvalidArgument;
        device->ClearColor = (uint)color;
        return 0;
    }

    internal static long D3D10CreateDevice(UserProcess* process, DefenderWin32ProcessState* state,
        ulong adapter, ulong driverType, ulong software, ulong flags, ulong sdkVersion, ulong stackPointer)
    {
        _ = adapter; _ = driverType; _ = software; _ = flags; _ = sdkVersion;
        ulong output = DefenderWin32SystemCallDispatcher.ReadStackArgument(process, stackPointer, 6);
        if (TryProvider(process, state, 10, adapter, driverType, software, flags, output, out long provider)) return provider;
        return CreateDeviceAndWrite(process, state, DefenderGraphicsApi.Direct3D10,
            DefenderExtendedGraphicsObjectKind.D3D10Device, output, DefaultWidth, DefaultHeight);
    }

    internal static long D3D10CreateDeviceAndSwapChain(UserProcess* process, DefenderWin32ProcessState* state,
        ulong adapter, ulong driverType, ulong software, ulong flags, ulong sdkVersion, ulong stackPointer)
    {
        _ = adapter; _ = driverType; _ = software; _ = flags; _ = sdkVersion;
        ulong swapDescription = DefenderWin32SystemCallDispatcher.ReadStackArgument(process, stackPointer, 6);
        ulong outputSwap = DefenderWin32SystemCallDispatcher.ReadStackArgument(process, stackPointer, 7);
        ulong outputDevice = DefenderWin32SystemCallDispatcher.ReadStackArgument(process, stackPointer, 8);
        uint width = DefaultWidth, height = DefaultHeight; ReadPresentationSize(process, swapDescription, ref width, ref height);
        long created = CreateDeviceAndWrite(process, state, DefenderGraphicsApi.Direct3D10,
            DefenderExtendedGraphicsObjectKind.D3D10Device, outputDevice, width, height);
        if (created != 0) return created;
        ulong swap = CreateObject(process, state, DefenderExtendedGraphicsObjectKind.D3D9Device,
            FindContext(process, outputDevice), 32);
        return swap != 0 && outputSwap != 0 && UserAddressSpaceManager.WriteUserUInt64(process, outputSwap, swap) ? 0 : ErrorOutOfMemory;
    }

    internal static long D3D12CreateDevice(UserProcess* process, DefenderWin32ProcessState* state,
        ulong adapter, ulong minimumFeatureLevel, ulong iid, ulong output)
    {
        _ = adapter; _ = minimumFeatureLevel; _ = iid;
        if (TryProvider(process, state, 12, adapter, minimumFeatureLevel, iid, 0, output, out long provider)) return provider;
        return CreateDeviceAndWrite(process, state, DefenderGraphicsApi.Direct3D12,
            DefenderExtendedGraphicsObjectKind.D3D12Device, output, DefaultWidth, DefaultHeight);
    }

    internal static long D3D12GetDebugInterface(UserProcess* process, DefenderWin32ProcessState* state,
        ulong iid, ulong output)
    {
        _ = iid;
        ulong debug = CreateObject(process, state, DefenderExtendedGraphicsObjectKind.D3D12Device, 0, 16);
        return debug != 0 && output != 0 && UserAddressSpaceManager.WriteUserUInt64(process, output, debug) ? 0 : ErrorOutOfMemory;
    }

    internal static long D3D12CreateCommandQueue(UserProcess* process, DefenderWin32ProcessState* state,
        ulong self, ulong description, ulong iid, ulong output)
    {
        _ = description; _ = iid;
        DefenderExtendedGraphicsObject* device = Find(process, self);
        if (device == null || device->Kind != DefenderExtendedGraphicsObjectKind.D3D12Device) return ErrorInvalidArgument;
        ulong queue = CreateObject(process, state, DefenderExtendedGraphicsObjectKind.D3D12Queue, device->GraphicsContext, 32);
        return queue != 0 && output != 0 && UserAddressSpaceManager.WriteUserUInt64(process, output, queue) ? 0 : ErrorOutOfMemory;
    }

    internal static long D3D12CreateCommandList(UserProcess* process, DefenderWin32ProcessState* state,
        ulong self, ulong nodeMask, ulong type, ulong allocator, ulong initialState, ulong stackPointer)
    {
        _ = nodeMask; _ = type; _ = allocator; _ = initialState;
        DefenderExtendedGraphicsObject* device = Find(process, self);
        ulong output = DefenderWin32SystemCallDispatcher.ReadStackArgument(process, stackPointer, 7);
        if (device == null || device->Kind != DefenderExtendedGraphicsObjectKind.D3D12Device) return ErrorInvalidArgument;
        ulong list = CreateObject(process, state, DefenderExtendedGraphicsObjectKind.D3D12CommandList, device->GraphicsContext, 96);
        return list != 0 && output != 0 && UserAddressSpaceManager.WriteUserUInt64(process, output, list) ? 0 : ErrorOutOfMemory;
    }

    internal static long D3D12ExecuteCommandLists(UserProcess* process, ulong self, ulong count, ulong lists)
    {
        _ = count; _ = lists;
        DefenderExtendedGraphicsObject* queue = Find(process, self);
        if (queue == null || queue->Kind != DefenderExtendedGraphicsObjectKind.D3D12Queue) return 0;
        DefenderGraphicsSubmitStatus status = DefenderGraphicsApiRuntime.Draw(queue->GraphicsContext,
            0xFF202040U, DefenderGraphicsBackend.Software);
        return status == DefenderGraphicsSubmitStatus.Success ? 0 : ErrorUnsupported;
    }

    internal static long D3DCompile(UserProcess* process, DefenderWin32ProcessState* state,
        ulong source, ulong sourceBytes, ulong sourceName, ulong defines, ulong include, ulong stackPointer)
    {
        _ = sourceName; _ = defines; _ = include;
        ulong entry = DefenderWin32SystemCallDispatcher.ReadStackArgument(process, stackPointer, 6);
        ulong target = DefenderWin32SystemCallDispatcher.ReadStackArgument(process, stackPointer, 7);
        ulong flags1 = DefenderWin32SystemCallDispatcher.ReadStackArgument(process, stackPointer, 8);
        ulong flags2 = DefenderWin32SystemCallDispatcher.ReadStackArgument(process, stackPointer, 9);
        ulong outputCode = DefenderWin32SystemCallDispatcher.ReadStackArgument(process, stackPointer, 10);
        ulong outputError = DefenderWin32SystemCallDispatcher.ReadStackArgument(process, stackPointer, 11);
        _ = entry; _ = target; _ = flags1; _ = flags2;
        if (outputError != 0) UserAddressSpaceManager.WriteUserUInt64(process, outputError, 0);
        if (source == 0 || sourceBytes == 0 || sourceBytes > 4UL * 1024UL * 1024UL || outputCode == 0 ||
            !UserAddressSpaceManager.IsMapped(process, source, (nuint)sourceBytes, false)) return ErrorInvalidArgument;
        ulong data = AllocateUser(process, state, (uint)sourceBytes, 16);
        byte* buffer = (byte*)Kernel.AllocateKernelMemory((nuint)sourceBytes, 16);
        if (data == 0 || buffer == null) { if (buffer != null) Kernel.FreeKernelMemory(buffer); return ErrorOutOfMemory; }
        bool copied = UserAddressSpaceManager.ReadUserBytes(process, source, buffer, (nuint)sourceBytes) &&
            UserAddressSpaceManager.WriteVirtual(process, data, buffer, (nuint)sourceBytes);
        Kernel.FreeKernelMemory(buffer);
        if (!copied) return ErrorInvalidArgument;
        ulong blob = CreateObject(process, state, DefenderExtendedGraphicsObjectKind.ShaderBlob, 0, 16);
        DefenderExtendedGraphicsObject* record = Find(process, blob);
        if (record == null) return ErrorOutOfMemory;
        record->DataPointer = data; record->DataBytes = (uint)sourceBytes;
        return UserAddressSpaceManager.WriteUserUInt64(process, outputCode, blob) ? 0 : ErrorInvalidArgument;
    }

    internal static long D3DReflect(UserProcess* process, DefenderWin32ProcessState* state,
        ulong source, ulong sourceBytes, ulong iid, ulong output)
    {
        _ = source; _ = sourceBytes; _ = iid;
        ulong reflection = CreateObject(process, state, DefenderExtendedGraphicsObjectKind.ShaderBlob, 0, 16);
        return reflection != 0 && output != 0 && UserAddressSpaceManager.WriteUserUInt64(process, output, reflection) ? 0 : ErrorOutOfMemory;
    }

    internal static long CreateFactory(UserProcess* process, DefenderWin32ProcessState* state,
        DefenderExtendedGraphicsObjectKind kind, ulong output)
    {
        ulong factory = CreateObject(process, state, kind, 0, 32);
        return factory != 0 && output != 0 && UserAddressSpaceManager.WriteUserUInt64(process, output, factory) ? 0 : ErrorOutOfMemory;
    }

    internal static long DirectDrawCreateEx(UserProcess* process, DefenderWin32ProcessState* state,
        ulong guid, ulong output, ulong iid, ulong outer)
    { _ = guid; _ = iid; _ = outer; return CreateFactory(process, state, DefenderExtendedGraphicsObjectKind.DirectDraw, output); }

    internal static long BlobGetBufferPointer(UserProcess* process, ulong self)
    { DefenderExtendedGraphicsObject* blob = Find(process, self); return blob != null && blob->Kind == DefenderExtendedGraphicsObjectKind.ShaderBlob ? unchecked((long)blob->DataPointer) : 0; }
    internal static long BlobGetBufferSize(UserProcess* process, ulong self)
    { DefenderExtendedGraphicsObject* blob = Find(process, self); return blob != null && blob->Kind == DefenderExtendedGraphicsObjectKind.ShaderBlob ? blob->DataBytes : 0; }

    internal static long QueryInterface(UserProcess* process, ulong self, ulong iid, ulong output)
    { _ = iid; DefenderExtendedGraphicsObject* item = Find(process, self); if (item == null || output == 0) return unchecked((int)0x80004002U);
      item->ReferenceCount++; return UserAddressSpaceManager.WriteUserUInt64(process, output, self) ? 0 : ErrorInvalidArgument; }
    internal static long AddRef(UserProcess* process, ulong self)
    { DefenderExtendedGraphicsObject* item = Find(process, self); return item == null ? 0 : ++item->ReferenceCount; }
    internal static long Release(UserProcess* process, ulong self)
    { DefenderExtendedGraphicsObject* item = Find(process, self); if (item == null) return 0; if (item->ReferenceCount != 0) item->ReferenceCount--;
      uint count = item->ReferenceCount; if (count == 0) *item = default; return count; }

    internal static void ReleaseProcess(UserProcess* process)
    { if (process == null || !s_initialized) return; for (int index = 0; index < MaximumObjects; index++)
      if (s_objects[index].ProcessId == process->ProcessId) s_objects[index] = default; }

    private static long CreateDeviceAndWrite(UserProcess* process, DefenderWin32ProcessState* state,
        DefenderGraphicsApi api, DefenderExtendedGraphicsObjectKind kind, ulong output, uint width, uint height)
    {
        if (output == 0) return ErrorInvalidArgument;
        uint context = CreateContext(process, api, width, height); if (context == 0) return ErrorUnsupported;
        ulong device = CreateObject(process, state, kind, context, kind == DefenderExtendedGraphicsObjectKind.D3D12Device ? 128 : 96);
        return device != 0 && UserAddressSpaceManager.WriteUserUInt64(process, output, device) ? 0 : ErrorOutOfMemory;
    }

    private static uint CreateContext(UserProcess* process, DefenderGraphicsApi api, uint width, uint height)
    {
        if (process == null || !Initialize()) return 0;
        if (!DefenderGraphicsApiRuntime.IsInitialized && !DefenderGraphicsApiRuntime.Initialize()) return 0;
        uint context = DefenderGraphicsApiRuntime.CreateContext((uint)process->ProcessId, api, width, height);
        if (context == 0 || !DefenderGraphicsApiRuntime.CompileDefaultPipeline(context)) return 0;
        return DefenderGraphicsApiRuntime.UploadDefaultTriangle(context, width, height) ? context : 0;
    }

    private static long PresentObject(UserProcess* process, ulong self)
    {
        DefenderExtendedGraphicsObject* item = Find(process, self);
        if (item == null || item->GraphicsContext == 0) return ErrorInvalidArgument;
        DefenderGraphicsSubmitStatus status = DefenderGraphicsApiRuntime.Draw(item->GraphicsContext,
            item->ClearColor == 0 ? 0xFF202040U : item->ClearColor, DefenderGraphicsBackend.Software);
        return status == DefenderGraphicsSubmitStatus.Success ? 0 : ErrorUnsupported;
    }

    private static ulong CreateObject(UserProcess* process, DefenderWin32ProcessState* state,
        DefenderExtendedGraphicsObjectKind kind, uint graphicsContext, int vtableEntries)
    {
        if (!Initialize() || process == null || state == null || vtableEntries < 3 || vtableEntries > 128) return 0;
        ulong table = AllocateUser(process, state, (uint)vtableEntries * 8U, 16);
        ulong instance = AllocateUser(process, state, 32, 16);
        if (table == 0 || instance == 0) return 0;
        WriteVtable(process, state, table, 0, DefenderWin32Api.ComQueryInterface);
        WriteVtable(process, state, table, 1, DefenderWin32Api.ComAddRef);
        WriteVtable(process, state, table, 2, DefenderWin32Api.ComRelease);
        if (kind == DefenderExtendedGraphicsObjectKind.D3D9)
            WriteVtable(process, state, table, 16, DefenderWin32Api.D3D9CreateDevice);
        if (kind == DefenderExtendedGraphicsObjectKind.D3D9Device)
        { WriteVtable(process, state, table, 17, DefenderWin32Api.D3D9Present); WriteVtable(process, state, table, 43, DefenderWin32Api.D3D9Clear); }
        if (kind == DefenderExtendedGraphicsObjectKind.D3D12Device)
        { WriteVtable(process, state, table, 8, DefenderWin32Api.D3D12CreateCommandQueue); WriteVtable(process, state, table, 12, DefenderWin32Api.D3D12CreateCommandList); }
        if (kind == DefenderExtendedGraphicsObjectKind.D3D12Queue)
            WriteVtable(process, state, table, 10, DefenderWin32Api.D3D12ExecuteCommandLists);
        if (kind == DefenderExtendedGraphicsObjectKind.ShaderBlob)
        { WriteVtable(process, state, table, 3, DefenderWin32Api.D3DBlobGetBufferPointer); WriteVtable(process, state, table, 4, DefenderWin32Api.D3DBlobGetBufferSize); }
        if (!UserAddressSpaceManager.WriteUserUInt64(process, instance, table)) return 0;
        for (int index = 0; index < MaximumObjects; index++)
        {
            DefenderExtendedGraphicsObject* record = &s_objects[index];
            if (record->UserPointer != 0) continue;
            *record = default; record->UserPointer = instance; record->ProcessId = process->ProcessId;
            record->ReferenceCount = 1; record->Kind = kind; record->GraphicsContext = graphicsContext;
            return instance;
        }
        return 0;
    }

    private static ulong AllocateUser(UserProcess* process, DefenderWin32ProcessState* state, uint bytes, uint alignment)
    {
        ulong cursor = (state->VirtualCursor + alignment - 1) & ~((ulong)alignment - 1);
        ulong mapped = (bytes + 4095U) & ~4095UL;
        if (cursor == 0 || cursor > UserPointerValidator.UserMaximum - mapped ||
            !UserAddressSpaceManager.MapZeroRange(process, cursor, mapped, true, false)) return 0;
        state->VirtualCursor = cursor + mapped; return cursor;
    }

    private static void WriteVtable(UserProcess* process, DefenderWin32ProcessState* state,
        ulong table, int index, DefenderWin32Api api)
    { ulong thunk = DefenderWin32ImportResolver.GetOrCreateThunk(process, state, api);
      if (thunk != 0) UserAddressSpaceManager.WriteUserUInt64(process, table + (ulong)index * 8UL, thunk); }

    private static DefenderExtendedGraphicsObject* Find(UserProcess* process, ulong pointer)
    { if (process == null || pointer == 0 || !s_initialized) return null; for (int index = 0; index < MaximumObjects; index++)
      if (s_objects[index].ProcessId == process->ProcessId && s_objects[index].UserPointer == pointer) return &s_objects[index]; return null; }

    private static uint FindContext(UserProcess* process, ulong outputPointer)
    { ulong value; if (outputPointer == 0 || !UserAddressSpaceManager.ReadUserUInt64(process, outputPointer, out value)) return 0;
      DefenderExtendedGraphicsObject* item = Find(process, value); return item == null ? 0 : item->GraphicsContext; }

    private static void ReadPresentationSize(UserProcess* process, ulong pointer, ref uint width, ref uint height)
    {
        if (process == null || pointer == 0) return;
        byte* data = stackalloc byte[16]; if (!UserAddressSpaceManager.ReadUserBytes(process, pointer, data, 16)) return;
        uint requestedWidth = DefenderPortablePeRuntime.Read32(data), requestedHeight = DefenderPortablePeRuntime.Read32(data + 4);
        if (requestedWidth >= 64 && requestedWidth <= 8192) width = requestedWidth;
        if (requestedHeight >= 64 && requestedHeight <= 8192) height = requestedHeight;
    }

    private static bool TryProvider(UserProcess* process, DefenderWin32ProcessState* state, uint api,
        ulong argument1, ulong argument2, ulong argument3, ulong argument4, ulong output, out long result)
    {
        DefenderGraphicsProviderRequest request = default; request.Process = process; request.State = state; request.Api = api;
        request.Argument1 = argument1; request.Argument2 = argument2; request.Argument3 = argument3; request.Argument4 = argument4; request.Output = output;
        int provider = DefenderWindowsRuntimeBroker.CreateGraphicsObject(api, &request, out bool handled);
        result = provider; return handled;
    }

    private static bool Initialize()
    {
        if (s_initialized) return true;
        s_objects = (DefenderExtendedGraphicsObject*)Kernel.AllocateKernelMemory(
            (nuint)(sizeof(DefenderExtendedGraphicsObject) * MaximumObjects), 64);
        if (s_objects == null) return false;
        for (int index = 0; index < MaximumObjects; index++) s_objects[index] = default;
        s_initialized = true; return true;
    }
}

internal static unsafe class DefenderWin32ComRouter
{
    internal static long QueryInterface(UserProcess* process, ulong self, ulong iid, ulong output)
    {
        long extended = DefenderWin32ExtendedGraphicsRuntime.QueryInterface(process, self, iid, output);
        return extended != unchecked((int)0x80004002U) ? extended :
            DefenderWin32DirectXRuntime.QueryInterface(process, self, iid, output);
    }

    internal static long AddRef(UserProcess* process, ulong self)
    {
        long extended = DefenderWin32ExtendedGraphicsRuntime.AddRef(process, self);
        return extended != 0 ? extended : DefenderWin32DirectXRuntime.AddRef(process, self);
    }

    internal static long Release(UserProcess* process, ulong self)
    {
        long extended = DefenderWin32ExtendedGraphicsRuntime.Release(process, self);
        return extended != 0 ? extended : DefenderWin32DirectXRuntime.Release(process, self);
    }
}
