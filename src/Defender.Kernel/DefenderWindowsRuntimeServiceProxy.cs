using System.Runtime.InteropServices;

[StructLayout(LayoutKind.Sequential)]
internal unsafe struct DefenderWindowsRuntimeServiceRegistrationV1
{
    internal uint AbiVersion;
    internal uint StructureBytes;
    internal DefenderWindowsRuntimeProviderKindV4 Kind;
    internal byte Reserved0;
    internal ushort Priority;
    internal uint PortHandle;
    internal uint MaximumConcurrentOperations;
    internal uint MaximumCrashesPerBoot;
    internal DefenderWindowsRuntimeCapabilityV4 Capabilities;
    internal ulong MaximumOperationBytes;
    internal ulong DefaultTimeoutMicroseconds;
    internal fixed byte ImageSha256[32];
    internal fixed byte ProviderName[32];
    internal fixed byte ProviderVersion[24];
}

[StructLayout(LayoutKind.Sequential, Size = 16 * 256)]
internal unsafe struct DefenderWindowsRuntimeServiceStorageV1
{
    internal fixed byte Bytes[16 * 256];
}

internal static unsafe class DefenderWindowsRuntimeServiceProxy
{
    internal const uint ServiceAbiVersion = 1;
    private const uint RequestMagic = 0x51525744U; // DWRQ
    private const uint ResponseMagic = 0x50525744U; // DWRP
    private const uint MessageMagic = 0x31535744U; // DWS1
    private const int MaximumServices = 16;
    private const int ServiceRecordBytes = 256;
    private const int RequestHeaderBytes = 128;
    private const int ResponseHeaderBytes = 24;
    private const int MaximumStagedBytes = 8 * 1024 * 1024;
    private const int IpcMessageBytes = 192;
    private const int StagingDirectoryLength = 21;
    private static DefenderWindowsRuntimeServiceStorageV1 s_services;
    private static KernelMutex s_mutex;

    [StructLayout(LayoutKind.Sequential)]
    private struct ServiceRecord
    {
        internal byte Used;
        internal byte Initialized;
        internal ushort Slot;
        internal int ProcessId;
        internal int PortHandle;
        internal DefenderWindowsRuntimeProviderKindV4 Kind;
        internal byte Reserved0;
        internal ushort Priority;
        internal DefenderWindowsRuntimeCapabilityV4 Capabilities;
        internal ulong DefaultTimeoutMicroseconds;
        internal fixed byte ImageSha256[32];
        internal fixed byte ProviderName[32];
        internal fixed byte ProviderVersion[24];
        internal DefenderWindowsRuntimeHostServicesV4* Host;
    }

    internal static long Register(UserProcess* process, ulong registrationPointer, ulong registrationBytes)
    {
        if (process == null || registrationPointer == 0 ||
            registrationBytes < (ulong)sizeof(DefenderWindowsRuntimeServiceRegistrationV1)) return -22;
        DefenderWindowsRuntimeServiceRegistrationV1 registration = default;
        if (!UserMemoryAccess.CopyFromUser(process, &registration, registrationPointer,
            (nuint)sizeof(DefenderWindowsRuntimeServiceRegistrationV1))) return -14;
        if (!Validate(&registration) || !IpcManager.IsOwnedPublicPort(process->ProcessId,
            (int)registration.PortHandle)) return -22;
        if (!DefenderWindowsRuntimePackageManager.IsAuthorizedServiceRegistration(
            registration.ProviderName, 32, registration.Kind, registration.Capabilities,
            registration.ImageSha256)) return -13;
        if (process->PolicySealed == 0 && process->SandboxLocked == 0)
        {
            if (!ChromiumSandboxManager.ConfigureWindowsRuntimeService(process, registration.Kind)) return -13;
        }
        else if (process->SandboxRole != ChromiumProcessRole.WindowsRuntimeService) return -13;
        ulong required = (ulong)(ProcessCapability.Ipc | ProcessCapability.FileRead |
            ProcessCapability.FileWrite | ProcessCapability.SharedMemory);
        if ((process->Capabilities & required) != required || process->PolicySealed == 0 ||
            process->SandboxLocked == 0 || process->NoNewPrivileges == 0) return -13;

        if (!IpcManager.GrantTrustedBrokerAccess(process->ProcessId,
            (int)registration.PortHandle)) return -13;

        ServiceRecord* record = null;
        s_mutex.Acquire();
        fixed (byte* storage = s_services.Bytes)
        {
            for (int index = 0; index < MaximumServices; index++)
            {
                ServiceRecord* candidate = (ServiceRecord*)(storage + index * ServiceRecordBytes);
                if (candidate->Used == 0) { record = candidate; *record = default; record->Slot = (ushort)index; break; }
            }
            if (record != null)
            {
                record->Used = 1;
                record->ProcessId = process->ProcessId;
                record->PortHandle = (int)registration.PortHandle;
                record->Kind = registration.Kind;
                record->Priority = registration.Priority;
                record->Capabilities = registration.Capabilities;
                record->DefaultTimeoutMicroseconds = registration.DefaultTimeoutMicroseconds;
                Copy32(record->ImageSha256, registration.ImageSha256);
                CopyFixed(record->ProviderName, 32, registration.ProviderName, 32);
                CopyFixed(record->ProviderVersion, 24, registration.ProviderVersion, 24);
            }
        }
        s_mutex.Release();
        if (record == null) return -28;

        DefenderWindowsRuntimeProviderRegistrationV4 provider = default;
        provider.AbiVersion = DefenderWindowsRuntimeProviderV4.ProviderAbiVersion;
        provider.Kind = registration.Kind;
        provider.SignatureTrusted = 1;
        provider.SandboxVerified = 1;
        provider.SyscallFilterVerified = 1;
        provider.NamespaceIsolationVerified = 1;
        provider.ControlFlowIntegrityVerified = 1;
        provider.WriteXorExecuteVerified = 1;
        provider.ReproducibleBuildVerified = 1;
        provider.Priority = registration.Priority;
        provider.Capabilities = registration.Capabilities;
        provider.MaximumConcurrentOperations = registration.MaximumConcurrentOperations;
        provider.MaximumCrashesPerBoot = registration.MaximumCrashesPerBoot;
        provider.MaximumOperationBytes = registration.MaximumOperationBytes;
        provider.DefaultTimeoutMicroseconds = registration.DefaultTimeoutMicroseconds;
        Copy32(provider.ImageSha256, registration.ImageSha256);
        CopyFixed(provider.ProviderName, 32, registration.ProviderName, 32);
        CopyFixed(provider.ProviderVersion, 24, registration.ProviderVersion, 24);
        provider.ProviderContext = record;
        provider.Initialize = &Initialize;
        provider.Shutdown = &Shutdown;
        provider.Probe = &Probe;
        provider.Execute = &Execute;
        provider.Cancel = &Cancel;
        provider.Health = &Health;
        if (!DefenderWindowsRuntimeProviderV4.Register(&provider))
        {
            s_mutex.Acquire(); *record = default; s_mutex.Release(); return -17;
        }
        SystemLogManager.Log(SystemLogLevel.Audit, "winprovider",
            "Isolated user-mode Windows runtime service registered through the DWS1 proxy.");
        return record->Slot + 1;
    }

    internal static void CloseProcess(int processId)
    {
        if (processId <= 0) return;
        DefenderWindowsRuntimeProviderKindV4* kinds =
            stackalloc DefenderWindowsRuntimeProviderKindV4[MaximumServices];
        byte* digests = stackalloc byte[MaximumServices * 32];
        int count = 0;
        s_mutex.Acquire();
        fixed (byte* storage = s_services.Bytes)
        {
            for (int index = 0; index < MaximumServices && count < MaximumServices; index++)
            {
                ServiceRecord* record = (ServiceRecord*)(storage + index * ServiceRecordBytes);
                if (record->Used == 0 || record->ProcessId != processId) continue;
                record->Initialized = 0;
                kinds[count] = record->Kind;
                Copy32(digests + count * 32, record->ImageSha256);
                count++;
            }
        }
        s_mutex.Release();
        for (int index = 0; index < count; index++)
            DefenderWindowsRuntimeProviderV4.Retire(kinds[index], digests + index * 32);
    }

    [UnmanagedCallersOnly]
    private static int Initialize(void* context, void* hostServices)
    {
        ServiceRecord* record = (ServiceRecord*)context;
        if (!Reachable(record) || hostServices == null) return -2;
        record->Host = (DefenderWindowsRuntimeHostServicesV4*)hostServices;
        record->Initialized = 1;
        return 0;
    }

    [UnmanagedCallersOnly]
    private static void Shutdown(void* context)
    {
        ServiceRecord* record = (ServiceRecord*)context;
        if (record == null) return;
        record->Initialized = 0;
        record->Used = 0;
    }

    [UnmanagedCallersOnly]
    private static int Probe(void* context, DefenderWindowsRuntimeRequestV4* request, uint* score)
    {
        ServiceRecord* record = (ServiceRecord*)context;
        if (!Alive(record) || request == null || score == null) return -5;
        *score = record->Priority;
        return 0;
    }

    [UnmanagedCallersOnly]
    private static int Execute(void* context, DefenderWindowsRuntimeRequestV4* request)
    {
        ServiceRecord* record = (ServiceRecord*)context;
        if (!Alive(record) || request == null) return -5;
        if (request->Input0.Data != null && request->Input0.Bytes == 0 ||
            request->Input1.Data != null && request->Input1.Bytes == 0 ||
            request->Input2.Data != null && request->Input2.Bytes == 0) return -1;
        if (!TryAdd(request->Input0.Bytes, request->Input1.Bytes, out ulong inputBytes) ||
            !TryAdd(inputBytes, request->Input2.Bytes, out inputBytes) ||
            inputBytes > MaximumStagedBytes || inputBytes > (ulong)(int.MaxValue - RequestHeaderBytes)) return -4;
        int blobBytes = RequestHeaderBytes + (int)inputBytes;
        byte* blob = (byte*)Kernel.AllocateKernelMemory((nuint)blobBytes, 16);
        if (blob == null) return -4;
        for (int index = 0; index < blobBytes; index++) blob[index] = 0;
        Write32(blob, RequestMagic); Write16(blob + 4, 1); Write16(blob + 6, RequestHeaderBytes);
        Write32(blob + 8, (uint)request->Operation); Write64(blob + 16, request->OperationId);
        Write64(blob + 24, (ulong)request->RequiredCapabilities);
        Write64(blob + 32, request->MemoryLimitBytes); Write64(blob + 40, request->TimeLimitMicroseconds);
        Write32(blob + 48, request->OwnerProcessId); Write32(blob + 52, request->Flags);
        Write64(blob + 56, request->Argument0); Write64(blob + 64, request->Argument1);
        Write64(blob + 72, request->Argument2); Write64(blob + 80, request->Argument3);
        Write64(blob + 88, request->Input0.Bytes); Write64(blob + 96, request->Input1.Bytes);
        Write64(blob + 104, request->Input2.Bytes); Write64(blob + 112, request->Output.Bytes);
        int cursor = RequestHeaderBytes;
        if (!CopyInput(blob, blobBytes, ref cursor, request->Input0) ||
            !CopyInput(blob, blobBytes, ref cursor, request->Input1) ||
            !CopyInput(blob, blobBytes, ref cursor, request->Input2))
        { Kernel.FreeKernelMemory(blob); return -2; }

        byte* requestPath = stackalloc byte[64]; byte* responsePath = stackalloc byte[64];
        int requestPathLength = BuildStagingPath(request->OperationId, true, requestPath);
        int responsePathLength = BuildStagingPath(request->OperationId, false, responsePath);
        byte* staging = stackalloc byte[StagingDirectoryLength]; WriteStagingDirectory(staging);
        Fat32FileSystem.EnsureSystemDirectory(staging, StagingDirectoryLength);
        Fat32FileSystem.DeleteSystemPath(responsePath, responsePathLength, false);
        bool staged = Fat32FileSystem.EnsureSystemFile(requestPath, requestPathLength, blob, blobBytes);
        Kernel.FreeKernelMemory(blob);
        if (!staged) return -1;

        byte* message = stackalloc byte[IpcMessageBytes];
        for (int index = 0; index < IpcMessageBytes; index++) message[index] = 0;
        Write32(message, MessageMagic); Write16(message + 4, 2); message[6] = 1;
        Write64(message + 8, request->OperationId);
        message[16] = (byte)requestPathLength; message[17] = (byte)responsePathLength;
        for (int index = 0; index < requestPathLength; index++) message[20 + index] = requestPath[index];
        for (int index = 0; index < responsePathLength; index++) message[84 + index] = responsePath[index];
        uint correlation = (uint)(request->OperationId ^ (request->OperationId >> 32));
        IpcManager.DiscardCorrelatedReplies(IpcManager.TrustedKernelBrokerId, record->PortHandle, record->ProcessId,
            correlation, 1, request->OperationId);
        int sent = IpcManager.Send(IpcManager.TrustedKernelBrokerId, record->PortHandle, message, IpcMessageBytes, correlation);
        if (sent < 0) { Cleanup(requestPath, requestPathLength, responsePath, responsePathLength); return -5; }

        ulong timeout = request->TimeLimitMicroseconds == 0 ? record->DefaultTimeoutMicroseconds : request->TimeLimitMicroseconds;
        ulong ticks = timeout / 10000UL; if (ticks == 0) ticks = 1; if (ticks > 12000) ticks = 12000;
        int waitResult = WaitForServiceReply(record, correlation, 1, request->OperationId,
            ticks, out int providerResult);
        if (waitResult < 0)
        {
            Cleanup(requestPath, requestPathLength, responsePath, responsePathLength);
            return waitResult;
        }
        int result = ReadResponse(request, responsePath, responsePathLength, request->OperationId);
        if (result != providerResult) result = -5;
        Cleanup(requestPath, requestPathLength, responsePath, responsePathLength);
        return result;
    }

    [UnmanagedCallersOnly]
    private static int Cancel(void* context, ulong operationId)
    {
        ServiceRecord* record = (ServiceRecord*)context;
        if (!Alive(record) || operationId == 0) return -2;
        byte* message = stackalloc byte[32];
        for (int index = 0; index < 32; index++) message[index] = 0;
        Write32(message, MessageMagic); Write16(message + 4, 2); message[6] = 2; message[7] = 1; Write64(message + 8, operationId);
        uint correlation = (uint)(operationId ^ (operationId >> 32));
        return IpcManager.Send(IpcManager.TrustedKernelBrokerId, record->PortHandle, message, 32, correlation) < 0 ? -5 : 0;
    }

    [UnmanagedCallersOnly]
    private static int Health(void* context, uint* flags)
    {
        ServiceRecord* record = (ServiceRecord*)context;
        if (flags == null) return -2;
        *flags = Alive(record) ? 1U : 0U;
        return *flags == 0 ? -5 : 0;
    }

    private static int ReadResponse(DefenderWindowsRuntimeRequestV4* request, byte* path, int pathLength, ulong expectedOperationId)
    {
        uint bytes, cluster; byte attributes;
        if (!StorageStack.GetFileInfo(path, pathLength, out bytes, out cluster, out attributes) ||
            bytes < ResponseHeaderBytes || bytes > MaximumStagedBytes + ResponseHeaderBytes) return -5;
        byte* response = (byte*)Kernel.AllocateKernelMemory(bytes, 16);
        if (response == null) return -4;
        int read;
        bool ok = StorageStack.ReadFile(path, pathLength, response, (int)bytes, out read) && read == (int)bytes &&
            Read32(response) == ResponseMagic && Read16(response + 4) == 2 &&
            Read16(response + 6) == ResponseHeaderBytes && Read64(response + 16) == expectedOperationId;
        if (!ok) { Kernel.FreeKernelMemory(response); return -5; }
        int result = unchecked((int)Read32(response + 8));
        uint outputBytes = Read32(response + 12);
        if (outputBytes > bytes - ResponseHeaderBytes || outputBytes > request->Output.Bytes ||
            (outputBytes != 0 && request->Output.Data == null)) result = -4;
        else if (outputBytes != 0)
            for (uint index = 0; index < outputBytes; index++) ((byte*)request->Output.Data)[index] = response[ResponseHeaderBytes + index];
        request->Output.Bytes = outputBytes;
        Kernel.FreeKernelMemory(response);
        return result;
    }

    private static int WaitForServiceReply(ServiceRecord* record, uint correlation, byte command,
        ulong operationId, ulong timeoutTicks, out int providerResult)
    {
        providerResult = 0;
        ulong now = Kernel.ClockTicks;
        ulong deadline = ulong.MaxValue - now < timeoutTicks ? ulong.MaxValue : now + timeoutTicks;
        byte* reply = stackalloc byte[32];
        int sender = 0; uint replyCorrelation = 0; int received = -11;
        while (Kernel.ClockTicks < deadline)
        {
            received = IpcManager.ReceiveCorrelatedReply(IpcManager.TrustedKernelBrokerId, record->PortHandle,
                record->ProcessId, correlation, command, operationId, reply, 32,
                out sender, out replyCorrelation);
            if (received >= 0) break;
            if (received != -11) return -5;
            if (!Alive(record)) return -5;
            Kernel.EnableInterrupts(); Kernel.SleepKernelThread(1); Kernel.DisableInterrupts();
        }
        if (received < 0) return -6;
        if (received != 24 || sender != record->ProcessId || replyCorrelation != correlation ||
            Read32(reply) != MessageMagic || Read16(reply + 4) != 2 || reply[6] != command ||
            Read64(reply + 16) != operationId) return -5;
        providerResult = unchecked((int)Read32(reply + 8));
        return 0;
    }

    private static bool TryAdd(ulong left, ulong right, out ulong result)
    {
        result = left + right;
        return result >= left;
    }

    private static bool CopyInput(byte* destination, int capacity, ref int cursor, DefenderWindowsRuntimeBufferV4 input)
    {
        if (input.Bytes == 0) return true;
        if (input.Data == null || input.Bytes > (ulong)(capacity - cursor)) return false;
        for (ulong index = 0; index < input.Bytes; index++) destination[cursor + (int)index] = ((byte*)input.Data)[index];
        cursor += (int)input.Bytes; return true;
    }

    private static bool Alive(ServiceRecord* record) => record != null && record->Initialized != 0 && Reachable(record);

    private static bool Reachable(ServiceRecord* record)
    {
        if (record == null || record->Used == 0 || record->ProcessId <= 0) return false;
        UserProcess* process = ProtectedExecution.FindProcessById(record->ProcessId);
        return process != null && process->State != UserProcessState.Exited && process->State != UserProcessState.Faulted &&
            IpcManager.IsOwnedPublicPort(record->ProcessId, record->PortHandle);
    }

    private static bool Validate(DefenderWindowsRuntimeServiceRegistrationV1* registration)
    {
        if (registration == null || registration->AbiVersion != ServiceAbiVersion ||
            registration->StructureBytes != sizeof(DefenderWindowsRuntimeServiceRegistrationV1) ||
            (byte)registration->Kind < 1 || (byte)registration->Kind > 6 || registration->Priority == 0 ||
            registration->Capabilities == 0 || registration->PortHandle == 0 ||
            registration->MaximumConcurrentOperations == 0 || registration->MaximumConcurrentOperations > 32 ||
            registration->MaximumCrashesPerBoot == 0 || registration->MaximumCrashesPerBoot > 32 ||
            registration->MaximumOperationBytes < 16UL * 1024UL * 1024UL ||
            registration->MaximumOperationBytes > 8UL * 1024UL * 1024UL * 1024UL ||
            registration->DefaultTimeoutMicroseconds == 0 || registration->DefaultTimeoutMicroseconds > 120000000UL)
            return false;
        return NonZero(registration->ImageSha256, 32) && SafeText(registration->ProviderName, 32) &&
            SafeText(registration->ProviderVersion, 24);
    }

    private static int BuildStagingPath(ulong operationId, bool request, byte* output)
    {
        WriteStagingDirectory(output); int cursor = StagingDirectoryLength; output[cursor++] = (byte)'/';
        output[cursor++] = request ? (byte)'Q' : (byte)'P';
        for (int shift = 60; shift >= 0; shift -= 4)
        { int value = (int)((operationId >> shift) & 15UL); output[cursor++] = (byte)(value < 10 ? '0' + value : 'A' + value - 10); }
        output[cursor++] = (byte)'.'; output[cursor++] = request ? (byte)'R' : (byte)'R';
        output[cursor++] = request ? (byte)'E' : (byte)'S'; output[cursor++] = request ? (byte)'Q' : (byte)'P';
        return cursor;
    }

    private static void WriteStagingDirectory(byte* output)
    {
        byte* text = stackalloc byte[StagingDirectoryLength]
        { (byte)'S',(byte)'Y',(byte)'S',(byte)'T',(byte)'E',(byte)'M',(byte)'/',(byte)'W',(byte)'I',(byte)'N',
          (byte)'R',(byte)'U',(byte)'N',(byte)'T',(byte)'I',(byte)'M',(byte)'E',(byte)'/',(byte)'I',(byte)'P',(byte)'C' };
        for (int index = 0; index < StagingDirectoryLength; index++) output[index] = text[index];
    }

    private static void Cleanup(byte* request, int requestLength, byte* response, int responseLength)
    { Fat32FileSystem.DeleteSystemPath(request, requestLength, false); Fat32FileSystem.DeleteSystemPath(response, responseLength, false); }
    private static bool NonZero(byte* value, int length){byte aggregate=0;for(int i=0;i<length;i++)aggregate|=value[i];return aggregate!=0;}
    private static bool SafeText(byte* value,int capacity){int length=0;for(;length<capacity&&value[length]!=0;length++){byte c=value[length];if(c<32||c>126)return false;}return length>0&&length<capacity;}
    private static void Copy32(byte* destination,byte* source){for(int i=0;i<32;i++)destination[i]=source[i];}
    private static void CopyFixed(byte* destination,int destinationBytes,byte* source,int sourceBytes){int count=destinationBytes<sourceBytes?destinationBytes:sourceBytes;for(int i=0;i<count;i++)destination[i]=source[i];}
    private static ushort Read16(byte* p)=>(ushort)(p[0]|p[1]<<8); private static uint Read32(byte* p)=>(uint)(p[0]|p[1]<<8|p[2]<<16|p[3]<<24); private static ulong Read64(byte* p)=>(ulong)Read32(p)|((ulong)Read32(p+4)<<32);
    private static void Write16(byte* p,ushort v){p[0]=(byte)v;p[1]=(byte)(v>>8);} private static void Write32(byte* p,uint v){p[0]=(byte)v;p[1]=(byte)(v>>8);p[2]=(byte)(v>>16);p[3]=(byte)(v>>24);} private static void Write64(byte* p,ulong v){Write32(p,(uint)v);Write32(p+4,(uint)(v>>32));}
}
