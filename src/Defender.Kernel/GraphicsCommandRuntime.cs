using System.Runtime.InteropServices;

internal enum DefenderGraphicsBackend : byte
{
    Software = 1,
    VirtioGpu = 2,
    VmwareSvga = 3,
    Intel = 4,
    Amd = 5,
    Nvidia = 6
}

internal enum DefenderGraphicsResourceKind : byte
{
    None = 0,
    Buffer = 1,
    Image2D = 2,
    ShaderModule = 3,
    Pipeline = 4
}

internal enum DefenderGraphicsFormat : byte
{
    Unknown = 0,
    Bgra8Unorm = 1,
    Depth24 = 2,
    VertexPositionColor = 3
}

internal enum DefenderGraphicsCommandOpcode : byte
{
    BeginRenderTarget = 1,
    ClearColorDepth = 2,
    BindPipeline = 3,
    BindVertexBuffer = 4,
    SetViewport = 5,
    Draw = 6,
    End = 255
}

internal enum DefenderGraphicsSubmitStatus : byte
{
    Success = 0,
    NotInitialized = 1,
    InvalidHandle = 2,
    InvalidState = 3,
    CapacityExceeded = 4,
    UnsupportedBackend = 5,
    ValidationFailed = 6,
    DeviceLost = 7,
    Timeout = 8
}

[StructLayout(LayoutKind.Sequential)]
internal unsafe struct DefenderGraphicsResource
{
    internal uint Handle;
    internal uint Generation;
    internal DefenderGraphicsResourceKind Kind;
    internal DefenderGraphicsFormat Format;
    internal ushort Flags;
    internal uint Width;
    internal uint Height;
    internal uint Stride;
    internal uint SizeBytes;
    internal ulong Address;
    internal ulong AuxiliaryAddress;
}

[StructLayout(LayoutKind.Sequential)]
internal struct DefenderGraphicsPipelineState
{
    internal uint VertexShader;
    internal uint FragmentShader;
    internal uint Flags;
    internal uint Reserved;
}

[StructLayout(LayoutKind.Sequential)]
internal struct DefenderGraphicsCommand
{
    internal DefenderGraphicsCommandOpcode Opcode;
    internal byte Reserved0;
    internal ushort Reserved1;
    internal uint Argument0;
    internal uint Argument1;
    internal uint Argument2;
    internal uint Argument3;
    internal ulong Argument4;
}

[StructLayout(LayoutKind.Sequential)]
internal unsafe struct DefenderGraphicsCommandBuffer
{
    internal uint Handle;
    internal uint Generation;
    internal uint OwnerProcessId;
    internal ushort Count;
    internal byte Recording;
    internal byte Executable;
    internal fixed byte Reserved[4];
    internal DefenderGraphicsCommand* Commands;
}

[StructLayout(LayoutKind.Sequential)]
internal struct DefenderGraphicsFence
{
    internal ulong Value;
    internal ulong CompletedValue;
    internal DefenderGraphicsSubmitStatus LastStatus;
    internal byte DeviceLost;
    internal ushort Reserved;
    internal uint Generation;
}

internal static unsafe class DefenderGraphicsCommandRuntime
{
    internal const int MaximumResources = 256;
    internal const int MaximumCommandBuffers = 16;
    internal const int CommandsPerBuffer = 256;
    internal const uint MaximumBufferBytes = 16U * 1024U * 1024U;
    internal const uint MaximumImageDimension = 8192;
    internal const ulong MaximumAllocatedBytes = 256UL * 1024UL * 1024UL;

    private static DefenderGraphicsResource* s_resources;
    private static DefenderGraphicsCommandBuffer* s_commandBuffers;
    private static DefenderGraphicsFence s_fence;
    private static uint s_resourceGeneration;
    private static uint s_commandGeneration;
    private static uint s_nextResource;
    private static uint s_nextCommandBuffer;
    private static bool s_initialized;
    private static bool s_softwareReady;
    private static ulong s_allocatedBytes;

    internal static bool IsInitialized => s_initialized;
    internal static bool SoftwareSubmissionReady => s_softwareReady;
    internal static ulong SubmittedFence => s_fence.Value;
    internal static ulong CompletedFence => s_fence.CompletedValue;
    internal static DefenderGraphicsSubmitStatus LastSubmitStatus => s_fence.LastStatus;
    internal static ulong AllocatedBytes => s_allocatedBytes;

    internal static bool Initialize()
    {
        if (s_initialized) return s_softwareReady;
        s_resources = (DefenderGraphicsResource*)Kernel.AllocateKernelMemory(
            (nuint)(sizeof(DefenderGraphicsResource) * MaximumResources), 64);
        s_commandBuffers = (DefenderGraphicsCommandBuffer*)Kernel.AllocateKernelMemory(
            (nuint)(sizeof(DefenderGraphicsCommandBuffer) * MaximumCommandBuffers), 64);
        if (s_resources == null || s_commandBuffers == null) return false;
        Zero((byte*)s_resources, sizeof(DefenderGraphicsResource) * MaximumResources);
        Zero((byte*)s_commandBuffers, sizeof(DefenderGraphicsCommandBuffer) * MaximumCommandBuffers);
        for (int index = 0; index < MaximumCommandBuffers; index++)
        {
            DefenderGraphicsCommand* commands = (DefenderGraphicsCommand*)Kernel.AllocateKernelMemory(
                (nuint)(sizeof(DefenderGraphicsCommand) * CommandsPerBuffer), 64);
            if (commands == null) return false;
            Zero((byte*)commands, sizeof(DefenderGraphicsCommand) * CommandsPerBuffer);
            s_commandBuffers[index].Commands = commands;
            s_commandBuffers[index].Handle = (uint)(index + 1);
        }
        s_resourceGeneration = 1;
        s_commandGeneration = 1;
        s_nextResource = 0;
        s_nextCommandBuffer = 0;
        s_fence = default;
        s_allocatedBytes = 0;
        s_initialized = true;
        s_softwareReady = GraphicsDriverRuntime.Software3DReady;
        return s_softwareReady;
    }

    internal static uint CreateBuffer(uint sizeBytes, DefenderGraphicsFormat format,
        byte* initialData, uint initialBytes)
    {
        if (!s_initialized || sizeBytes == 0 || sizeBytes > MaximumBufferBytes ||
            initialBytes > sizeBytes || (initialBytes != 0 && initialData == null)) return 0;
        if (!ReserveBytes(sizeBytes)) return 0;
        DefenderGraphicsResource* resource = AllocateResource();
        if (resource == null) { ReleaseBytes(sizeBytes); return 0; }
        byte* memory = (byte*)Kernel.AllocateKernelMemory(sizeBytes, 64);
        if (memory == null) { *resource = default; ReleaseBytes(sizeBytes); return 0; }
        Zero(memory, (int)sizeBytes);
        for (uint index = 0; index < initialBytes; index++) memory[index] = initialData[index];
        resource->Kind = DefenderGraphicsResourceKind.Buffer;
        resource->Format = format;
        resource->SizeBytes = sizeBytes;
        resource->Address = (ulong)memory;
        return resource->Handle;
    }

    internal static uint CreateImage2D(uint width, uint height, DefenderGraphicsFormat format)
    {
        if (!s_initialized || width == 0 || height == 0 || width > MaximumImageDimension ||
            height > MaximumImageDimension || format != DefenderGraphicsFormat.Bgra8Unorm) return 0;
        ulong pixels = (ulong)width * height;
        if (pixels == 0 || pixels > MaximumBufferBytes / 4U) return 0;
        uint bytes = (uint)pixels * 4U;
        ulong totalBytes = (ulong)bytes * 2UL;
        if (!ReserveBytes(totalBytes)) return 0;
        DefenderGraphicsResource* resource = AllocateResource();
        if (resource == null) { ReleaseBytes(totalBytes); return 0; }
        uint* color = (uint*)Kernel.AllocateKernelMemory(bytes, 64);
        uint* depth = (uint*)Kernel.AllocateKernelMemory(bytes, 64);
        if (color == null || depth == null)
        {
            if (color != null) Kernel.FreeKernelMemory(color);
            if (depth != null) Kernel.FreeKernelMemory(depth);
            *resource = default;
            ReleaseBytes(totalBytes);
            return 0;
        }
        DefenderSoftware3d.Clear(color, depth, (int)width, (int)height, (int)width,
            0xFF000000U, 0x00FFFFFFU);
        resource->Kind = DefenderGraphicsResourceKind.Image2D;
        resource->Format = format;
        resource->Width = width;
        resource->Height = height;
        resource->Stride = width * 4U;
        resource->SizeBytes = bytes;
        resource->Address = (ulong)color;
        resource->AuxiliaryAddress = (ulong)depth;
        return resource->Handle;
    }

    internal static uint CreateShader(byte* source, int length, DefenderShaderStage stage)
    {
        if (!s_initialized || source == null || length <= 0) return 0;
        uint moduleBytes = (uint)sizeof(DefenderShaderModule);
        if (!ReserveBytes(moduleBytes)) return 0;
        DefenderShaderModule* module = (DefenderShaderModule*)Kernel.AllocateKernelMemory(
            (nuint)moduleBytes, 16);
        if (module == null) { ReleaseBytes(moduleBytes); return 0; }
        if (DefenderShaderCompiler.Compile(source, length, stage, module) != DefenderShaderCompileStatus.Success)
        {
            Kernel.FreeKernelMemory(module);
            ReleaseBytes(moduleBytes);
            return 0;
        }
        DefenderGraphicsResource* resource = AllocateResource();
        if (resource == null)
        {
            Kernel.FreeKernelMemory(module);
            ReleaseBytes(moduleBytes);
            return 0;
        }
        module->Handle = resource->Handle;
        resource->Kind = DefenderGraphicsResourceKind.ShaderModule;
        resource->Format = DefenderGraphicsFormat.Unknown;
        resource->SizeBytes = (uint)sizeof(DefenderShaderModule);
        resource->Address = (ulong)module;
        return resource->Handle;
    }

    internal static uint CreatePipeline(uint vertexShader, uint fragmentShader)
    {
        DefenderGraphicsResource* vertex = ResolveResource(vertexShader, DefenderGraphicsResourceKind.ShaderModule);
        DefenderGraphicsResource* fragment = ResolveResource(fragmentShader, DefenderGraphicsResourceKind.ShaderModule);
        if (vertex == null || fragment == null) return 0;
        DefenderShaderModule* vertexModule = (DefenderShaderModule*)vertex->Address;
        DefenderShaderModule* fragmentModule = (DefenderShaderModule*)fragment->Address;
        if (vertexModule->Stage != DefenderShaderStage.Vertex || fragmentModule->Stage != DefenderShaderStage.Fragment ||
            vertexModule->Status != DefenderShaderCompileStatus.Success ||
            fragmentModule->Status != DefenderShaderCompileStatus.Success) return 0;
        uint stateBytes = (uint)sizeof(DefenderGraphicsPipelineState);
        if (!ReserveBytes(stateBytes)) return 0;
        DefenderGraphicsPipelineState* state = (DefenderGraphicsPipelineState*)Kernel.AllocateKernelMemory(
            (nuint)stateBytes, 16);
        if (state == null) { ReleaseBytes(stateBytes); return 0; }
        state->VertexShader = vertexShader;
        state->FragmentShader = fragmentShader;
        state->Flags = 1;
        state->Reserved = 0;
        DefenderGraphicsResource* resource = AllocateResource();
        if (resource == null)
        {
            Kernel.FreeKernelMemory(state);
            ReleaseBytes(stateBytes);
            return 0;
        }
        resource->Kind = DefenderGraphicsResourceKind.Pipeline;
        resource->Address = (ulong)state;
        resource->SizeBytes = (uint)sizeof(DefenderGraphicsPipelineState);
        return resource->Handle;
    }

    internal static uint BeginCommandBuffer(uint ownerProcessId)
    {
        if (!s_initialized) return 0;
        for (int attempt = 0; attempt < MaximumCommandBuffers; attempt++)
        {
            uint index = (s_nextCommandBuffer + (uint)attempt) % MaximumCommandBuffers;
            DefenderGraphicsCommandBuffer* commandBuffer = &s_commandBuffers[index];
            if (commandBuffer->Recording != 0) continue;
            commandBuffer->Generation = ++s_commandGeneration;
            if (commandBuffer->Generation == 0) commandBuffer->Generation = ++s_commandGeneration;
            commandBuffer->OwnerProcessId = ownerProcessId;
            commandBuffer->Count = 0;
            commandBuffer->Recording = 1;
            commandBuffer->Executable = 0;
            Zero((byte*)commandBuffer->Commands, sizeof(DefenderGraphicsCommand) * CommandsPerBuffer);
            s_nextCommandBuffer = (index + 1) % MaximumCommandBuffers;
            return commandBuffer->Handle;
        }
        return 0;
    }

    internal static bool Record(uint commandBufferHandle, DefenderGraphicsCommand command)
    {
        DefenderGraphicsCommandBuffer* commandBuffer = ResolveCommandBuffer(commandBufferHandle);
        if (commandBuffer == null || commandBuffer->Recording == 0 || commandBuffer->Executable != 0 ||
            commandBuffer->Count >= CommandsPerBuffer) return false;
        commandBuffer->Commands[commandBuffer->Count++] = command;
        return true;
    }

    internal static bool EndCommandBuffer(uint commandBufferHandle)
    {
        DefenderGraphicsCommandBuffer* commandBuffer = ResolveCommandBuffer(commandBufferHandle);
        if (commandBuffer == null || commandBuffer->Recording == 0 || commandBuffer->Count == 0) return false;
        DefenderGraphicsCommand end = default;
        end.Opcode = DefenderGraphicsCommandOpcode.End;
        if (commandBuffer->Count >= CommandsPerBuffer) return false;
        commandBuffer->Commands[commandBuffer->Count++] = end;
        commandBuffer->Recording = 0;
        commandBuffer->Executable = 1;
        return true;
    }

    internal static DefenderGraphicsSubmitStatus Submit(uint commandBufferHandle,
        DefenderGraphicsBackend backend, ulong* fenceValue)
    {
        if (!s_initialized) return Complete(DefenderGraphicsSubmitStatus.NotInitialized, fenceValue, false);
        DefenderGraphicsCommandBuffer* commandBuffer = ResolveCommandBuffer(commandBufferHandle);
        if (commandBuffer == null || commandBuffer->Executable == 0 || commandBuffer->Recording != 0)
            return Complete(DefenderGraphicsSubmitStatus.InvalidState, fenceValue, false);
        DefenderGraphicsSubmitStatus status;
        if (backend == DefenderGraphicsBackend.Software)
            status = ExecuteSoftware(commandBuffer);
        else if (backend == DefenderGraphicsBackend.VirtioGpu)
            status = VirtioGpu2dRuntime.Submit(commandBuffer);
        else if (backend == DefenderGraphicsBackend.VmwareSvga)
            status = VmwareSvgaRuntime.Submit(commandBuffer);
        else
            status = DefenderGraphicsSubmitStatus.UnsupportedBackend;
        commandBuffer->Executable = 0;
        commandBuffer->Count = 0;
        return Complete(status, fenceValue,
            status == DefenderGraphicsSubmitStatus.DeviceLost || status == DefenderGraphicsSubmitStatus.Timeout);
    }

    internal static void ReleaseProcess(uint ownerProcessId)
    {
        if (!s_initialized || ownerProcessId == 0) return;
        for (int index = 0; index < MaximumCommandBuffers; index++)
        {
            DefenderGraphicsCommandBuffer* commandBuffer = &s_commandBuffers[index];
            if (commandBuffer->OwnerProcessId != ownerProcessId) continue;
            commandBuffer->OwnerProcessId = 0;
            commandBuffer->Count = 0;
            commandBuffer->Recording = 0;
            commandBuffer->Executable = 0;
            Zero((byte*)commandBuffer->Commands, sizeof(DefenderGraphicsCommand) * CommandsPerBuffer);
        }
    }

    internal static bool DestroyResource(uint handle)
    {
        DefenderGraphicsResource* resource = ResolveResource(handle, DefenderGraphicsResourceKind.None);
        if (resource == null) return false;
        ulong released = 0;
        if (resource->Kind == DefenderGraphicsResourceKind.Image2D)
        {
            if (resource->Address != 0) Kernel.FreeKernelMemory((void*)resource->Address);
            if (resource->AuxiliaryAddress != 0) Kernel.FreeKernelMemory((void*)resource->AuxiliaryAddress);
            released = (ulong)resource->SizeBytes * 2UL;
        }
        else
        {
            if (resource->Address != 0) Kernel.FreeKernelMemory((void*)resource->Address);
            released = resource->SizeBytes;
        }
        *resource = default;
        ReleaseBytes(released);
        return true;
    }

    internal static bool IsFenceComplete(ulong fenceValue) => fenceValue != 0 && s_fence.CompletedValue >= fenceValue;

    internal static bool TryGetResource(uint handle, DefenderGraphicsResource* destination)
    {
        DefenderGraphicsResource* resource = ResolveResource(handle, DefenderGraphicsResourceKind.None);
        if (resource == null || destination == null) return false;
        *destination = *resource;
        return true;
    }

    private static DefenderGraphicsSubmitStatus ExecuteSoftware(DefenderGraphicsCommandBuffer* commandBuffer)
    {
        DefenderGraphicsResource* target = null;
        DefenderGraphicsResource* pipeline = null;
        DefenderGraphicsResource* vertexBuffer = null;
        uint viewportWidth = 0;
        uint viewportHeight = 0;
        bool ended = false;
        for (int index = 0; index < commandBuffer->Count; index++)
        {
            DefenderGraphicsCommand* command = &commandBuffer->Commands[index];
            if (command->Opcode == DefenderGraphicsCommandOpcode.BeginRenderTarget)
            {
                target = ResolveResource(command->Argument0, DefenderGraphicsResourceKind.Image2D);
                if (target == null) return DefenderGraphicsSubmitStatus.InvalidHandle;
                viewportWidth = target->Width;
                viewportHeight = target->Height;
            }
            else if (command->Opcode == DefenderGraphicsCommandOpcode.ClearColorDepth)
            {
                if (target == null) return DefenderGraphicsSubmitStatus.InvalidState;
                DefenderSoftware3d.Clear((uint*)target->Address, (uint*)target->AuxiliaryAddress,
                    (int)target->Width, (int)target->Height, (int)(target->Stride / 4U),
                    command->Argument0, command->Argument1 & 0x00FFFFFFU);
            }
            else if (command->Opcode == DefenderGraphicsCommandOpcode.BindPipeline)
            {
                pipeline = ResolveResource(command->Argument0, DefenderGraphicsResourceKind.Pipeline);
                if (pipeline == null) return DefenderGraphicsSubmitStatus.InvalidHandle;
            }
            else if (command->Opcode == DefenderGraphicsCommandOpcode.BindVertexBuffer)
            {
                vertexBuffer = ResolveResource(command->Argument0, DefenderGraphicsResourceKind.Buffer);
                if (vertexBuffer == null || vertexBuffer->Format != DefenderGraphicsFormat.VertexPositionColor)
                    return DefenderGraphicsSubmitStatus.InvalidHandle;
            }
            else if (command->Opcode == DefenderGraphicsCommandOpcode.SetViewport)
            {
                if (command->Argument0 == 0 || command->Argument1 == 0 || target == null ||
                    command->Argument0 > target->Width || command->Argument1 > target->Height)
                    return DefenderGraphicsSubmitStatus.ValidationFailed;
                viewportWidth = command->Argument0;
                viewportHeight = command->Argument1;
            }
            else if (command->Opcode == DefenderGraphicsCommandOpcode.Draw)
            {
                if (target == null || pipeline == null || vertexBuffer == null ||
                    command->Argument1 < 3 || (command->Argument1 % 3) != 0 ||
                    viewportWidth == 0 || viewportHeight == 0)
                    return DefenderGraphicsSubmitStatus.InvalidState;
                ulong requiredVertices64 = (ulong)command->Argument0 + command->Argument1;
                ulong requiredBytes = requiredVertices64 * (ulong)sizeof(DefenderSoftware3dVertex);
                if (requiredVertices64 > uint.MaxValue || requiredBytes > vertexBuffer->SizeBytes)
                    return DefenderGraphicsSubmitStatus.ValidationFailed;
                uint requiredVertices = (uint)requiredVertices64;
                DefenderSoftware3dVertex* vertices = (DefenderSoftware3dVertex*)vertexBuffer->Address;
                for (uint vertex = command->Argument0; vertex < requiredVertices; vertex += 3)
                {
                    if (!DefenderSoftware3d.DrawTriangle((uint*)target->Address,
                        (uint*)target->AuxiliaryAddress, (int)viewportWidth, (int)viewportHeight,
                        (int)(target->Stride / 4U), vertices[vertex], vertices[vertex + 1], vertices[vertex + 2]))
                        return DefenderGraphicsSubmitStatus.ValidationFailed;
                }
            }
            else if (command->Opcode == DefenderGraphicsCommandOpcode.End)
            {
                ended = true;
                break;
            }
            else return DefenderGraphicsSubmitStatus.ValidationFailed;
        }
        return ended ? DefenderGraphicsSubmitStatus.Success : DefenderGraphicsSubmitStatus.InvalidState;
    }

    private static DefenderGraphicsSubmitStatus Complete(DefenderGraphicsSubmitStatus status,
        ulong* fenceValue, bool deviceLost)
    {
        s_fence.Value++;
        if (s_fence.Value == 0) s_fence.Value++;
        s_fence.LastStatus = status;
        s_fence.Generation++;
        s_fence.DeviceLost = deviceLost ? (byte)1 : (byte)0;
        if (status == DefenderGraphicsSubmitStatus.Success || status == DefenderGraphicsSubmitStatus.UnsupportedBackend ||
            status == DefenderGraphicsSubmitStatus.ValidationFailed || status == DefenderGraphicsSubmitStatus.InvalidHandle ||
            status == DefenderGraphicsSubmitStatus.InvalidState)
            s_fence.CompletedValue = s_fence.Value;
        if (fenceValue != null) *fenceValue = s_fence.Value;
        return status;
    }

    private static DefenderGraphicsResource* AllocateResource()
    {
        for (int attempt = 0; attempt < MaximumResources; attempt++)
        {
            uint index = (s_nextResource + (uint)attempt) % MaximumResources;
            DefenderGraphicsResource* resource = &s_resources[index];
            if (resource->Kind != DefenderGraphicsResourceKind.None) continue;
            *resource = default;
            resource->Handle = index + 1;
            resource->Generation = ++s_resourceGeneration;
            if (resource->Generation == 0) resource->Generation = ++s_resourceGeneration;
            s_nextResource = (index + 1) % MaximumResources;
            return resource;
        }
        return null;
    }

    private static DefenderGraphicsResource* ResolveResource(uint handle, DefenderGraphicsResourceKind expected)
    {
        if (!s_initialized || handle == 0 || handle > MaximumResources) return null;
        DefenderGraphicsResource* resource = &s_resources[handle - 1];
        if (resource->Handle != handle || resource->Kind == DefenderGraphicsResourceKind.None) return null;
        if (expected != DefenderGraphicsResourceKind.None && resource->Kind != expected) return null;
        return resource;
    }

    private static DefenderGraphicsCommandBuffer* ResolveCommandBuffer(uint handle)
    {
        if (!s_initialized || handle == 0 || handle > MaximumCommandBuffers) return null;
        DefenderGraphicsCommandBuffer* commandBuffer = &s_commandBuffers[handle - 1];
        return commandBuffer->Handle == handle ? commandBuffer : null;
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

    private static bool ReserveBytes(ulong bytes)
    {
        if (bytes == 0 || bytes > MaximumAllocatedBytes || s_allocatedBytes > MaximumAllocatedBytes - bytes)
            return false;
        s_allocatedBytes += bytes;
        return true;
    }

    private static void ReleaseBytes(ulong bytes)
    {
        if (bytes >= s_allocatedBytes) s_allocatedBytes = 0;
        else s_allocatedBytes -= bytes;
    }

    private static void Zero(byte* memory, int bytes)
    {
        if (memory == null || bytes <= 0) return;
        for (int index = 0; index < bytes; index++) memory[index] = 0;
    }
}
