using System.Runtime.InteropServices;

internal enum DefenderGraphicsApi : byte
{
    Native = 1,
    OpenGl = 2,
    OpenGlEs = 3,
    Vulkan = 4,
    Direct3D11 = 5,
    MesaGallium = 6,
    Angle = 7,
    Direct3D9 = 8,
    Direct3D10 = 9,
    Direct3D12 = 10
}

internal enum DefenderGraphicsApiStage : byte
{
    Unavailable = 0,
    SourcePinned = 1,
    LoaderReady = 2,
    SoftwareSubset = 3,
    HardwareBackendPending = 4,
    ConformancePending = 5,
    Certified = 6
}

[StructLayout(LayoutKind.Sequential)]
internal struct DefenderGraphicsApiStatus
{
    internal uint AbiVersion;
    internal uint NativeCommandSubmission;
    internal uint ShaderCompiler;
    internal uint OpenGl;
    internal uint OpenGlEs;
    internal uint Vulkan;
    internal uint Direct3D11;
    internal uint Direct3D9;
    internal uint Direct3D10;
    internal uint Direct3D12;
    internal uint Mesa;
    internal uint Angle;
    internal uint SoftwareRenderer;
    internal uint VirtioGpuTransport;
    internal uint VirtioGpuSubmission;
    internal uint VmwareSvgaTransport;
    internal uint VmwareSvgaSubmission;
    internal uint VendorHardwareAcceleration;
    internal uint ConformanceCertified;
    internal ulong SubmittedFence;
    internal ulong CompletedFence;
}


[StructLayout(LayoutKind.Sequential)]
internal struct DefenderGraphicsCreateContextRequest
{
    internal uint AbiVersion;
    internal DefenderGraphicsApi Api;
    internal byte Reserved0;
    internal ushort Reserved1;
    internal uint Width;
    internal uint Height;
}

[StructLayout(LayoutKind.Sequential)]
internal struct DefenderGraphicsTriangleRequest
{
    internal uint AbiVersion;
    internal uint ContextHandle;
    internal DefenderSoftware3dVertex A;
    internal DefenderSoftware3dVertex B;
    internal DefenderSoftware3dVertex C;
}

[StructLayout(LayoutKind.Sequential)]
internal struct DefenderGraphicsSubmitRequest
{
    internal uint AbiVersion;
    internal uint ContextHandle;
    internal uint ClearColor;
    internal DefenderGraphicsBackend Backend;
    internal byte Reserved0;
    internal ushort Reserved1;
}

[StructLayout(LayoutKind.Sequential)]
internal struct DefenderGraphicsShaderRequest
{
    internal uint AbiVersion;
    internal uint ContextHandle;
    internal ulong VertexSource;
    internal uint VertexLength;
    internal uint Reserved0;
    internal ulong FragmentSource;
    internal uint FragmentLength;
    internal uint Reserved1;
}

[StructLayout(LayoutKind.Sequential)]
internal struct DefenderGraphicsContext
{
    internal uint Handle;
    internal uint OwnerProcessId;
    internal DefenderGraphicsApi Api;
    internal DefenderGraphicsApiStage Stage;
    internal ushort Flags;
    internal uint Width;
    internal uint Height;
    internal uint RenderTarget;
    internal uint Pipeline;
    internal uint VertexBuffer;
    internal uint VertexShader;
    internal uint FragmentShader;
    internal ulong LastFence;
}

internal static unsafe class DefenderGraphicsApiRuntime
{
    internal const uint AbiVersion = 1;
    internal const int MaximumContexts = 32;
    private static DefenderGraphicsContext* s_contexts;
    private static bool s_initialized;
    private static bool s_softwareApiReady;
    private static uint s_generation;

    internal static bool IsInitialized => s_initialized;
    internal static bool SoftwareApiReady => s_softwareApiReady;
    internal static uint Generation => s_generation;
    internal static bool HardwareApiReady => GraphicsDriverRuntime.Hardware3DReady &&
        (VirtioGpu2dRuntime.SubmissionReady || VmwareSvgaRuntime.SubmissionReady);

    internal static bool Initialize()
    {
        if (s_initialized) return s_softwareApiReady;
        s_contexts = (DefenderGraphicsContext*)Kernel.AllocateKernelMemory(
            (nuint)(sizeof(DefenderGraphicsContext) * MaximumContexts), 64);
        if (s_contexts == null) return false;
        for (int index = 0; index < MaximumContexts; index++) s_contexts[index] = default;
        if (!DefenderGraphicsCommandRuntime.Initialize()) return false;
        VirtioGpu2dRuntime.Initialize();
        VmwareSvgaRuntime.Initialize();
        s_generation = 1;
        s_initialized = true;
        s_softwareApiReady = DefenderGraphicsCommandRuntime.SoftwareSubmissionReady;
        return s_softwareApiReady;
    }

    internal static DefenderGraphicsApiStage StageFor(DefenderGraphicsApi api)
    {
        if (!s_initialized) return DefenderGraphicsApiStage.Unavailable;
        if (api == DefenderGraphicsApi.Native) return s_softwareApiReady ?
            DefenderGraphicsApiStage.SoftwareSubset : DefenderGraphicsApiStage.LoaderReady;
        if (api == DefenderGraphicsApi.OpenGl || api == DefenderGraphicsApi.OpenGlEs ||
            api == DefenderGraphicsApi.Vulkan || api == DefenderGraphicsApi.Direct3D11 ||
            api == DefenderGraphicsApi.Direct3D9 || api == DefenderGraphicsApi.Direct3D10 ||
            api == DefenderGraphicsApi.Direct3D12)
            return s_softwareApiReady ? DefenderGraphicsApiStage.SoftwareSubset : DefenderGraphicsApiStage.LoaderReady;
        if (api == DefenderGraphicsApi.MesaGallium || api == DefenderGraphicsApi.Angle)
            return DefenderGraphicsApiStage.SourcePinned;
        return DefenderGraphicsApiStage.Unavailable;
    }

    internal static uint CreateContext(uint ownerProcessId, DefenderGraphicsApi api,
        uint width, uint height)
    {
        if (!s_initialized || width == 0 || height == 0 || width > 4096 || height > 4096 ||
            StageFor(api) < DefenderGraphicsApiStage.SoftwareSubset) return 0;
        for (int index = 0; index < MaximumContexts; index++)
        {
            DefenderGraphicsContext* context = &s_contexts[index];
            if (context->Handle != 0) continue;
            uint target = DefenderGraphicsCommandRuntime.CreateImage2D(width, height,
                DefenderGraphicsFormat.Bgra8Unorm);
            if (target == 0) return 0;
            context->Handle = (uint)(index + 1);
            context->OwnerProcessId = ownerProcessId;
            context->Api = api;
            context->Stage = DefenderGraphicsApiStage.SoftwareSubset;
            context->Width = width;
            context->Height = height;
            context->RenderTarget = target;
            context->LastFence = 0;
            s_generation++;
            return context->Handle;
        }
        return 0;
    }

    internal static bool CompileDefaultPipeline(uint contextHandle)
    {
        DefenderGraphicsContext* context = ResolveContext(contextHandle);
        if (context == null) return false;
        byte* vertexSource = stackalloc byte[192];
        int vertexLength = WriteAscii(vertexSource, 192,
            "attribute vec4 a_position; attribute vec4 a_color; varying vec4 v_color; void main(){ gl_Position = a_position; v_color = a_color; }");
        byte* fragmentSource = stackalloc byte[160];
        int fragmentLength = WriteAscii(fragmentSource, 160,
            "precision mediump float; varying vec4 v_color; void main(){ gl_FragColor = v_color; }");
        uint vertex = DefenderGraphicsCommandRuntime.CreateShader(vertexSource, vertexLength,
            DefenderShaderStage.Vertex);
        uint fragment = DefenderGraphicsCommandRuntime.CreateShader(fragmentSource, fragmentLength,
            DefenderShaderStage.Fragment);
        uint pipeline = DefenderGraphicsCommandRuntime.CreatePipeline(vertex, fragment);
        if (pipeline == 0)
        {
            if (fragment != 0) DefenderGraphicsCommandRuntime.DestroyResource(fragment);
            if (vertex != 0) DefenderGraphicsCommandRuntime.DestroyResource(vertex);
            return false;
        }
        context->VertexShader = vertex;
        context->FragmentShader = fragment;
        context->Pipeline = pipeline;
        return true;
    }

    internal static bool UploadDefaultTriangle(uint contextHandle, uint width, uint height)
    {
        if (width < 16 || height < 16 || width > 8192 || height > 8192) return false;
        int left = (int)(width / 8U) << 4;
        int right = (int)(width * 7U / 8U) << 4;
        int top = (int)(height / 8U) << 4;
        int bottom = (int)(height * 7U / 8U) << 4;
        int center = (int)(width / 2U) << 4;
        DefenderSoftware3dVertex a = new DefenderSoftware3dVertex(left, bottom, 0x100U, 0xFFFF3030U);
        DefenderSoftware3dVertex b = new DefenderSoftware3dVertex(right, bottom, 0x100U, 0xFF30FF30U);
        DefenderSoftware3dVertex c = new DefenderSoftware3dVertex(center, top, 0x100U, 0xFF3030FFU);
        return UploadTriangle(contextHandle, a, b, c);
    }

    internal static bool UploadTriangle(uint contextHandle,
        DefenderSoftware3dVertex a, DefenderSoftware3dVertex b, DefenderSoftware3dVertex c)
    {
        DefenderGraphicsContext* context = ResolveContext(contextHandle);
        if (context == null) return false;
        DefenderSoftware3dVertex* vertices = stackalloc DefenderSoftware3dVertex[3];
        vertices[0] = a; vertices[1] = b; vertices[2] = c;
        uint replacement = DefenderGraphicsCommandRuntime.CreateBuffer(
            (uint)(sizeof(DefenderSoftware3dVertex) * 3), DefenderGraphicsFormat.VertexPositionColor,
            (byte*)vertices, (uint)(sizeof(DefenderSoftware3dVertex) * 3));
        if (replacement == 0) return false;
        uint previous = context->VertexBuffer;
        context->VertexBuffer = replacement;
        if (previous != 0) DefenderGraphicsCommandRuntime.DestroyResource(previous);
        return true;
    }

    internal static DefenderGraphicsSubmitStatus Draw(uint contextHandle, uint clearColor,
        DefenderGraphicsBackend backend)
    {
        DefenderGraphicsContext* context = ResolveContext(contextHandle);
        if (context == null || context->Pipeline == 0 || context->VertexBuffer == 0)
            return DefenderGraphicsSubmitStatus.InvalidState;
        uint commandBuffer = DefenderGraphicsCommandRuntime.BeginCommandBuffer(context->OwnerProcessId);
        if (commandBuffer == 0) return DefenderGraphicsSubmitStatus.CapacityExceeded;
        DefenderGraphicsCommand command = default;
        command.Opcode = DefenderGraphicsCommandOpcode.BeginRenderTarget;
        command.Argument0 = context->RenderTarget;
        if (!DefenderGraphicsCommandRuntime.Record(commandBuffer, command)) return DefenderGraphicsSubmitStatus.InvalidState;
        command = default; command.Opcode = DefenderGraphicsCommandOpcode.ClearColorDepth;
        command.Argument0 = clearColor; command.Argument1 = 0x00FFFFFFU;
        if (!DefenderGraphicsCommandRuntime.Record(commandBuffer, command)) return DefenderGraphicsSubmitStatus.InvalidState;
        command = default; command.Opcode = DefenderGraphicsCommandOpcode.BindPipeline;
        command.Argument0 = context->Pipeline;
        if (!DefenderGraphicsCommandRuntime.Record(commandBuffer, command)) return DefenderGraphicsSubmitStatus.InvalidState;
        command = default; command.Opcode = DefenderGraphicsCommandOpcode.BindVertexBuffer;
        command.Argument0 = context->VertexBuffer;
        if (!DefenderGraphicsCommandRuntime.Record(commandBuffer, command)) return DefenderGraphicsSubmitStatus.InvalidState;
        command = default; command.Opcode = DefenderGraphicsCommandOpcode.SetViewport;
        command.Argument0 = context->Width; command.Argument1 = context->Height;
        if (!DefenderGraphicsCommandRuntime.Record(commandBuffer, command)) return DefenderGraphicsSubmitStatus.InvalidState;
        command = default; command.Opcode = DefenderGraphicsCommandOpcode.Draw;
        command.Argument0 = 0; command.Argument1 = 3;
        if (!DefenderGraphicsCommandRuntime.Record(commandBuffer, command) ||
            !DefenderGraphicsCommandRuntime.EndCommandBuffer(commandBuffer))
            return DefenderGraphicsSubmitStatus.InvalidState;
        ulong fence = 0;
        DefenderGraphicsSubmitStatus status = DefenderGraphicsCommandRuntime.Submit(commandBuffer, backend, &fence);
        context->LastFence = fence;
        return status;
    }

    internal static long CreateUserContext(UserProcess* process, ulong requestPointer,
        ulong requestSize, ulong resultPointer, ulong resultSize)
    {
        if (process == null || requestPointer == 0 || resultPointer == 0 ||
            requestSize != (ulong)sizeof(DefenderGraphicsCreateContextRequest) || resultSize < 4) return -22;
        DefenderGraphicsCreateContextRequest request = default;
        if (!UserMemoryAccess.CopyFromUser(process, &request, requestPointer,
            (nuint)sizeof(DefenderGraphicsCreateContextRequest))) return -14;
        if (request.AbiVersion != AbiVersion || request.Width == 0 || request.Height == 0 ||
            request.Api < DefenderGraphicsApi.Native || request.Api > DefenderGraphicsApi.Direct3D12) return -22;
        uint handle = CreateContext((uint)process->ProcessId, request.Api, request.Width, request.Height);
        if (handle == 0) return -12;
        if (!CompileDefaultPipeline(handle))
        {
            DestroyContext(handle);
            return -38;
        }
        if (UserMemoryAccess.CopyToUser(process, resultPointer, &handle, 4)) return 4;
        DestroyContext(handle);
        return -14;
    }

    internal static long UploadUserTriangle(UserProcess* process, ulong requestPointer, ulong requestSize)
    {
        if (process == null || requestPointer == 0 ||
            requestSize != (ulong)sizeof(DefenderGraphicsTriangleRequest)) return -22;
        DefenderGraphicsTriangleRequest request = default;
        if (!UserMemoryAccess.CopyFromUser(process, &request, requestPointer,
            (nuint)sizeof(DefenderGraphicsTriangleRequest))) return -14;
        DefenderGraphicsContext* context = ResolveContext(request.ContextHandle);
        if (request.AbiVersion != AbiVersion || context == null ||
            context->OwnerProcessId != (uint)process->ProcessId) return -1;
        return UploadTriangle(request.ContextHandle, request.A, request.B, request.C) ? 0 : -22;
    }

    internal static long SubmitUserContext(UserProcess* process, ulong requestPointer,
        ulong requestSize, ulong resultPointer, ulong resultSize)
    {
        if (process == null || requestPointer == 0 || resultPointer == 0 || resultSize < 8 ||
            requestSize != (ulong)sizeof(DefenderGraphicsSubmitRequest)) return -22;
        DefenderGraphicsSubmitRequest request = default;
        if (!UserMemoryAccess.CopyFromUser(process, &request, requestPointer,
            (nuint)sizeof(DefenderGraphicsSubmitRequest))) return -14;
        DefenderGraphicsContext* context = ResolveContext(request.ContextHandle);
        if (request.AbiVersion != AbiVersion || context == null ||
            context->OwnerProcessId != (uint)process->ProcessId) return -1;
        DefenderGraphicsSubmitStatus status = Draw(request.ContextHandle, request.ClearColor, request.Backend);
        ulong fence = context->LastFence;
        if (!UserMemoryAccess.CopyToUser(process, resultPointer, &fence, 8)) return -14;
        return status == DefenderGraphicsSubmitStatus.Success ? 8 : -(1000 + (long)status);
    }

    internal static long CompileUserPipeline(UserProcess* process, ulong requestPointer, ulong requestSize)
    {
        if (process == null || requestPointer == 0 ||
            requestSize != (ulong)sizeof(DefenderGraphicsShaderRequest)) return -22;
        DefenderGraphicsShaderRequest request = default;
        if (!UserMemoryAccess.CopyFromUser(process, &request, requestPointer,
            (nuint)sizeof(DefenderGraphicsShaderRequest))) return -14;
        DefenderGraphicsContext* context = ResolveContext(request.ContextHandle);
        if (request.AbiVersion != AbiVersion || context == null ||
            context->OwnerProcessId != (uint)process->ProcessId || request.VertexSource == 0 ||
            request.FragmentSource == 0 || request.VertexLength == 0 || request.FragmentLength == 0 ||
            request.VertexLength > DefenderShaderCompiler.MaximumSourceBytes ||
            request.FragmentLength > DefenderShaderCompiler.MaximumSourceBytes) return -22;
        if (!UserAddressSpaceManager.IsMapped(process, request.VertexSource, (nuint)request.VertexLength, false) ||
            !UserAddressSpaceManager.IsMapped(process, request.FragmentSource, (nuint)request.FragmentLength, false)) return -14;
        byte* vertex = stackalloc byte[DefenderShaderCompiler.MaximumSourceBytes];
        byte* fragment = stackalloc byte[DefenderShaderCompiler.MaximumSourceBytes];
        if (!UserMemoryAccess.CopyFromUser(process, vertex, request.VertexSource, (nuint)request.VertexLength) ||
            !UserMemoryAccess.CopyFromUser(process, fragment, request.FragmentSource, (nuint)request.FragmentLength)) return -14;
        uint vertexShader = DefenderGraphicsCommandRuntime.CreateShader(vertex, (int)request.VertexLength,
            DefenderShaderStage.Vertex);
        uint fragmentShader = DefenderGraphicsCommandRuntime.CreateShader(fragment, (int)request.FragmentLength,
            DefenderShaderStage.Fragment);
        uint pipeline = DefenderGraphicsCommandRuntime.CreatePipeline(vertexShader, fragmentShader);
        if (pipeline == 0)
        {
            if (fragmentShader != 0) DefenderGraphicsCommandRuntime.DestroyResource(fragmentShader);
            if (vertexShader != 0) DefenderGraphicsCommandRuntime.DestroyResource(vertexShader);
            return -22;
        }
        uint oldPipeline = context->Pipeline;
        uint oldVertex = context->VertexShader;
        uint oldFragment = context->FragmentShader;
        context->Pipeline = pipeline;
        context->VertexShader = vertexShader;
        context->FragmentShader = fragmentShader;
        if (oldPipeline != 0) DefenderGraphicsCommandRuntime.DestroyResource(oldPipeline);
        if (oldFragment != 0) DefenderGraphicsCommandRuntime.DestroyResource(oldFragment);
        if (oldVertex != 0) DefenderGraphicsCommandRuntime.DestroyResource(oldVertex);
        return 0;
    }

    internal static void ReleaseProcess(uint ownerProcessId)
    {
        if (!s_initialized || ownerProcessId == 0) return;
        for (int index = 0; index < MaximumContexts; index++)
        {
            DefenderGraphicsContext* context = &s_contexts[index];
            if (context->Handle == 0 || context->OwnerProcessId != ownerProcessId) continue;
            DestroyContext(context->Handle);
        }
        DefenderGraphicsCommandRuntime.ReleaseProcess(ownerProcessId);
        s_generation++;
        if (s_generation == 0) s_generation = 1;
    }

    internal static long QueryStatus(UserProcess* process, ulong destination, ulong capacity)
    {
        if (process == null || destination == 0 || capacity < (ulong)sizeof(DefenderGraphicsApiStatus)) return -22;
        DefenderGraphicsApiStatus status = default;
        status.AbiVersion = AbiVersion;
        status.NativeCommandSubmission = DefenderGraphicsCommandRuntime.SoftwareSubmissionReady ? 1U : 0U;
        status.ShaderCompiler = DefenderGraphicsCommandRuntime.SoftwareSubmissionReady ? 1U : 0U;
        status.OpenGl = (uint)StageFor(DefenderGraphicsApi.OpenGl);
        status.OpenGlEs = (uint)StageFor(DefenderGraphicsApi.OpenGlEs);
        status.Vulkan = (uint)StageFor(DefenderGraphicsApi.Vulkan);
        status.Direct3D11 = (uint)StageFor(DefenderGraphicsApi.Direct3D11);
        status.Direct3D9 = (uint)StageFor(DefenderGraphicsApi.Direct3D9);
        status.Direct3D10 = (uint)StageFor(DefenderGraphicsApi.Direct3D10);
        status.Direct3D12 = (uint)StageFor(DefenderGraphicsApi.Direct3D12);
        status.Mesa = (uint)StageFor(DefenderGraphicsApi.MesaGallium);
        status.Angle = (uint)StageFor(DefenderGraphicsApi.Angle);
        status.SoftwareRenderer = GraphicsDriverRuntime.Software3DReady ? 1U : 0U;
        status.VirtioGpuTransport = VirtioGpu2dRuntime.TransportReady ? 1U : 0U;
        status.VirtioGpuSubmission = VirtioGpu2dRuntime.SubmissionReady ? 1U : 0U;
        status.VmwareSvgaTransport = VmwareSvgaRuntime.TransportReady ? 1U : 0U;
        status.VmwareSvgaSubmission = VmwareSvgaRuntime.SubmissionReady ? 1U : 0U;
        status.VendorHardwareAcceleration = HardwareApiReady ? 1U : 0U;
        status.ConformanceCertified = 0;
        status.SubmittedFence = DefenderGraphicsCommandRuntime.SubmittedFence;
        status.CompletedFence = DefenderGraphicsCommandRuntime.CompletedFence;
        return UserMemoryAccess.CopyToUser(process, destination, &status,
            (nuint)sizeof(DefenderGraphicsApiStatus)) ? sizeof(DefenderGraphicsApiStatus) : -14;
    }

    internal static bool TryGetContext(uint handle, DefenderGraphicsContext* destination)
    {
        DefenderGraphicsContext* context = ResolveContext(handle);
        if (context == null || destination == null) return false;
        *destination = *context;
        return true;
    }

    internal static string StageName(DefenderGraphicsApiStage stage) => stage switch
    {
        DefenderGraphicsApiStage.SourcePinned => "SOURCE PINNED",
        DefenderGraphicsApiStage.LoaderReady => "LOADER READY",
        DefenderGraphicsApiStage.SoftwareSubset => "SOFTWARE SUBSET OPERATIONAL",
        DefenderGraphicsApiStage.HardwareBackendPending => "HARDWARE BACKEND PENDING",
        DefenderGraphicsApiStage.ConformancePending => "CONFORMANCE PENDING",
        DefenderGraphicsApiStage.Certified => "CERTIFIED",
        _ => "UNAVAILABLE"
    };

    private static bool DestroyContext(uint handle)
    {
        DefenderGraphicsContext* context = ResolveContext(handle);
        if (context == null) return false;
        if (context->RenderTarget != 0) DefenderGraphicsCommandRuntime.DestroyResource(context->RenderTarget);
        if (context->VertexBuffer != 0) DefenderGraphicsCommandRuntime.DestroyResource(context->VertexBuffer);
        if (context->Pipeline != 0) DefenderGraphicsCommandRuntime.DestroyResource(context->Pipeline);
        if (context->FragmentShader != 0) DefenderGraphicsCommandRuntime.DestroyResource(context->FragmentShader);
        if (context->VertexShader != 0) DefenderGraphicsCommandRuntime.DestroyResource(context->VertexShader);
        *context = default;
        return true;
    }

    private static DefenderGraphicsContext* ResolveContext(uint handle)
    {
        if (!s_initialized || handle == 0 || handle > MaximumContexts) return null;
        DefenderGraphicsContext* context = &s_contexts[handle - 1];
        return context->Handle == handle ? context : null;
    }

    private static int WriteAscii(byte* destination, int capacity, string value)
    {
        if (destination == null || capacity <= 0 || value == null) return 0;
        fixed (char* characters = value)
        {
            int length = value.Length;
            if (length > capacity) length = capacity;
            for (int index = 0; index < length; index++) destination[index] = (byte)characters[index];
            return length;
        }
    }
}
