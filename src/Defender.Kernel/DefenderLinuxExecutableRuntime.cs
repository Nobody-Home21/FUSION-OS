using System;

// Built-in launch path for revision-pinned Linux ELF64 payloads. Dynamic images
// are entered through their approved PT_INTERP loader; ld-linux resolves the
// staged DT_NEEDED graph in the read-only DefenderOS Linux runtime root.
internal static unsafe class DefenderLinuxExecutableRuntime
{
    private const uint BrowserMemoryQuotaPages = 98304; // 384 MiB committed ceiling
    private const uint ApplicationMemoryQuotaPages = 131072; // 512 MiB committed ceiling
    private const uint ServiceMemoryQuotaPages = 196608; // 768 MiB committed ceiling
    private const uint MaximumProcesses = UserProcessLimits.MaximumProcesses;

    internal static uint ProcessLimit => MaximumProcesses;

    internal static DefenderCompatibilityLaunchResult Validate(byte* path, int pathLength)
    {
        if (!TryLoad(path, pathLength, out byte* image, out uint imageBytes))
            return DefenderCompatibilityLaunchResult.InvalidImage;
        bool valid = ValidateImage(image, imageBytes);
        Kernel.FreeKernelMemory(image);
        return valid ? DefenderCompatibilityLaunchResult.Success :
            DefenderCompatibilityLaunchResult.UnsupportedArchitecture;
    }

    internal static DefenderCompatibilityLaunchResult Launch(byte* path, int pathLength,
        byte* commandLine, int commandLineLength, uint ownerProcessId)
    {
        return LaunchDetached(path, pathLength, commandLine, commandLineLength, ownerProcessId,
            ChromiumProcessRole.LinuxApplication, ApplicationMemoryQuotaPages, out _);
    }

    internal static DefenderCompatibilityLaunchResult LaunchService(byte* path, int pathLength,
        byte* commandLine, int commandLineLength, uint ownerProcessId, ChromiumProcessRole role,
        out int processId)
    {
        if (!IsServiceRole(role))
        {
            processId = 0;
            return DefenderCompatibilityLaunchResult.IsolationFailure;
        }
        return LaunchDetached(path, pathLength, commandLine, commandLineLength, ownerProcessId,
            role, ServiceMemoryQuotaPages, out processId);
    }

    internal static DefenderCompatibilityLaunchResult LaunchWithRole(byte* path, int pathLength,
        byte* commandLine, int commandLineLength, uint ownerProcessId, ChromiumProcessRole role,
        out int processId)
    {
        if (role != ChromiumProcessRole.LinuxApplication && !IsServiceRole(role))
        {
            processId = 0;
            return DefenderCompatibilityLaunchResult.IsolationFailure;
        }
        uint quota = role == ChromiumProcessRole.LinuxApplication
            ? ApplicationMemoryQuotaPages : ServiceMemoryQuotaPages;
        return LaunchDetached(path, pathLength, commandLine, commandLineLength, ownerProcessId,
            role, quota, out processId);
    }

    private static bool IsServiceRole(ChromiumProcessRole role)
    {
        return role == ChromiumProcessRole.NetworkDiscoveryService ||
            role == ChromiumProcessRole.FileSharingService ||
            role == ChromiumProcessRole.FileTransferService ||
            role == ChromiumProcessRole.PrintService ||
            role == ChromiumProcessRole.WindowsRuntimeService ||
            role == ChromiumProcessRole.AndroidRuntimeService ||
            role == ChromiumProcessRole.DarwinRuntimeService ||
            role == ChromiumProcessRole.CompatibilityService ||
            role == ChromiumProcessRole.GraphicsRuntimeService ||
            role == ChromiumProcessRole.AudioRuntimeService ||
            role == ChromiumProcessRole.CameraRuntimeService ||
            role == ChromiumProcessRole.UsbRuntimeService ||
            role == ChromiumProcessRole.EnterpriseIdentityService;
    }

    private static DefenderCompatibilityLaunchResult LaunchDetached(byte* path, int pathLength,
        byte* commandLine, int commandLineLength, uint ownerProcessId, ChromiumProcessRole role,
        uint memoryQuotaPages, out int processId)
    {
        processId = 0;
        if (!ProtectedExecution.IsInitialized || ownerProcessId == 0)
            return DefenderCompatibilityLaunchResult.IsolationFailure;
        if (!TryLoad(path, pathLength, out byte* image, out uint imageBytes))
            return DefenderCompatibilityLaunchResult.InvalidImage;
        if (!ValidateImage(image, imageBytes))
        {
            Kernel.FreeKernelMemory(image);
            return DefenderCompatibilityLaunchResult.UnsupportedArchitecture;
        }

        byte* processName = stackalloc byte[32];
        int processNameLength = CopyBaseName(path, pathLength, processName, 31);
        UserProcess* process = ProtectedExecution.CreateChromiumProcess(
            processName, processNameLength, (int)ownerProcessId, role);
        if (process == null)
        {
            Kernel.FreeKernelMemory(image);
            return DefenderCompatibilityLaunchResult.IsolationFailure;
        }
        process->MemoryQuotaPages = memoryQuotaPages;
        bool prepared = ProtectedExecution.PrepareElfProcess(process, image, (nuint)imageBytes,
            path, pathLength, commandLine, commandLineLength);
        Kernel.FreeKernelMemory(image);
        if (!prepared) return DefenderCompatibilityLaunchResult.RelocationRejected;
        if (ProtectedExecution.StartDetached(process, out processId))
            return DefenderCompatibilityLaunchResult.Success;
        ReleasePreparedProcess(process);
        processId = 0;
        return DefenderCompatibilityLaunchResult.LaunchFailure;
    }

    internal static DefenderCompatibilityLaunchResult LaunchHeadlessWithPipes(
        byte* path, int pathLength, byte* commandLine, int commandLineLength,
        uint ownerProcessId, out int commandPipe, out int responsePipe)
    {
        commandPipe = -1;
        responsePipe = -1;
        if (!ProtectedExecution.IsInitialized || ownerProcessId == 0)
            return DefenderCompatibilityLaunchResult.IsolationFailure;
        if (!TryLoad(path, pathLength, out byte* image, out uint imageBytes))
            return DefenderCompatibilityLaunchResult.InvalidImage;
        if (!ValidateImage(image, imageBytes))
        {
            Kernel.FreeKernelMemory(image);
            return DefenderCompatibilityLaunchResult.UnsupportedArchitecture;
        }

        byte* processName = stackalloc byte[32];
        int processNameLength = CopyBaseName(path, pathLength, processName, 31);
        UserProcess* process = ProtectedExecution.CreateChromiumProcess(
            processName, processNameLength, (int)ownerProcessId, ChromiumProcessRole.Browser);
        if (process == null)
        {
            Kernel.FreeKernelMemory(image);
            return DefenderCompatibilityLaunchResult.IsolationFailure;
        }
        process->MemoryQuotaPages = BrowserMemoryQuotaPages;
        bool prepared = ProtectedExecution.PrepareElfProcess(process, image, (nuint)imageBytes,
            path, pathLength, commandLine, commandLineLength);
        Kernel.FreeKernelMemory(image);
        if (!prepared)
        {
            ReleasePreparedProcess(process);
            return DefenderCompatibilityLaunchResult.RelocationRejected;
        }

        int command = PosixPipeManager.CreateKernelChannel(process->ProcessId);
        if (command < 0)
        {
            ReleasePreparedProcess(process);
            return DefenderCompatibilityLaunchResult.IsolationFailure;
        }
        int response = PosixPipeManager.CreateKernelChannel(process->ProcessId);
        if (response < 0)
        {
            PosixPipeManager.CloseEndpoint(command, true);
            PosixPipeManager.CloseEndpoint(command, false);
            ReleasePreparedProcess(process);
            return DefenderCompatibilityLaunchResult.IsolationFailure;
        }

        // Chrome's --remote-debugging-pipe POSIX ABI reads commands from fd 3
        // and writes NUL-delimited protocol responses to fd 4. The opposite
        // endpoints remain owned by the DefenderOS CDP broker.
        int inputDescriptor = UserDescriptorTable.AllocateSpecialAt(process, 3,
            UserDescriptorTable.PipeReadFlag, (uint)command);
        int outputDescriptor = inputDescriptor == 3
            ? UserDescriptorTable.AllocateSpecialAt(process, 4,
                UserDescriptorTable.PipeWriteFlag, (uint)response)
            : -1;
        if (inputDescriptor != 3 || outputDescriptor != 4)
        {
            if (inputDescriptor == 3) UserDescriptorTable.Close(process, 3);
            PosixPipeManager.CloseEndpoint(command, false);
            PosixPipeManager.CloseEndpoint(response, true);
            PosixPipeManager.CloseEndpoint(response, false);
            ReleasePreparedProcess(process);
            return DefenderCompatibilityLaunchResult.IsolationFailure;
        }
        // The initial browser owns fd 3/fd 4. Renderer and utility execs must
        // not retain the DevTools transport.
        UserDescriptorTable.SetDescriptorFlags(process, 3, 1);
        UserDescriptorTable.SetDescriptorFlags(process, 4, 1);

        if (!ProtectedExecution.StartBackground(process))
        {
            // StartBackground releases the process object on failure. Close the
            // four pipe endpoint references explicitly because descriptor
            // teardown cannot run after that release.
            PosixPipeManager.CloseEndpoint(command, true);
            PosixPipeManager.CloseEndpoint(command, false);
            PosixPipeManager.CloseEndpoint(response, true);
            PosixPipeManager.CloseEndpoint(response, false);
            return DefenderCompatibilityLaunchResult.LaunchFailure;
        }

        commandPipe = command;
        responsePipe = response;
        return DefenderCompatibilityLaunchResult.Success;
    }

    private static void ReleasePreparedProcess(UserProcess* process)
    {
        if (process == null) return;
        UserDescriptorTable.CloseAll(process);
        ChromiumCompatibilityRuntime.ReleaseProcess(process);
        IpcManager.CloseProcessPorts(process->ProcessId);
        UserThreadRuntime.ReleaseProcess(process);
    }

    internal static bool ValidateImage(byte* image, uint imageBytes)
    {
        if (image == null || imageBytes < 64 || imageBytes > Elf64Loader.MaximumImageBytes ||
            !Elf64Loader.Validate(image, (nuint)imageBytes, out Elf64Loader.Header* header)) return false;
        byte osAbi = header->Identity[7];
        if (osAbi != 0 && osAbi != 3 &&
            (osAbi != Elf64Loader.DefenderOsAbi ||
             header->Identity[8] != Elf64Loader.DefenderAbiVersion)) return false;
        int interpreterCount = 0;
        int dynamicSegmentCount = 0;
        for (ushort index = 0; index < header->ProgramHeaderCount; index++)
        {
            Elf64Loader.ProgramHeader* segment = (Elf64Loader.ProgramHeader*)(image +
                header->ProgramHeaderOffset + (ulong)index * header->ProgramHeaderEntrySize);
            // Linux PT_GNU_STACK advertises whether the image requires an
            // executable stack. DefenderOS cannot safely grant W+X stack pages.
            // Reject rather than ignoring the requirement and crashing later.
            if (segment->Type == 0x6474E551U &&
                (segment->Flags & Elf64Loader.ExecutableFlag) != 0) return false;
            if (segment->Type == Elf64Loader.DynamicSegment)
            {
                dynamicSegmentCount++;
                if (dynamicSegmentCount != 1) return false;
                continue;
            }
            if (segment->Type != Elf64Loader.InterpreterSegment) continue;
            interpreterCount++;
            if (interpreterCount != 1 || segment->FileSize < 2 ||
                segment->FileSize > LinuxRuntimePath.MaximumPath ||
                segment->Offset > imageBytes || segment->FileSize > imageBytes - segment->Offset) return false;
            byte* interpreter = image + segment->Offset;
            int length = (int)segment->FileSize - 1;
            if (interpreter[length] != 0 ||
                !LinuxRuntimePath.IsApprovedInterpreter(interpreter, length)) return false;
        }
        // Stock Linux PIE executables are ET_DYN + PT_DYNAMIC + PT_INTERP.
        // Dynamically linked ET_EXEC images also require one approved loader.
        // Only a genuinely static ET_EXEC may enter without PT_INTERP.
        if (header->Type == Elf64Loader.SharedObjectType)
            return dynamicSegmentCount == 1 && interpreterCount == 1;
        if (header->Type != Elf64Loader.ExecutableType) return false;
        return dynamicSegmentCount == 0 ? interpreterCount == 0 : interpreterCount == 1;
    }

    private static bool TryLoad(byte* path, int pathLength, out byte* image, out uint imageBytes)
    {
        image = null; imageBytes = 0;
        if (path == null || pathLength <= 0 || pathLength > 191) return false;
        uint cluster; byte attributes;
        if (!StorageStack.GetFileInfo(path, pathLength, out imageBytes, out cluster, out attributes) ||
            (attributes & 0x10) != 0 || imageBytes < 64 ||
            imageBytes > Elf64Loader.MaximumImageBytes) return false;
        image = (byte*)Kernel.AllocateKernelMemory((nuint)imageBytes, 16);
        if (image == null) return false;
        int read;
        if (!StorageStack.ReadFile(path, pathLength, image, (int)imageBytes, out read) ||
            read != (int)imageBytes)
        {
            Kernel.FreeKernelMemory(image); image = null; imageBytes = 0; return false;
        }
        return true;
    }

    private static int CopyBaseName(byte* path, int pathLength, byte* destination, int capacity)
    {
        int start = 0;
        for (int index = 0; index < pathLength; index++)
            if (path[index] == (byte)'/') start = index + 1;
        int length = pathLength - start;
        if (length > capacity) length = capacity;
        for (int index = 0; index < length; index++) destination[index] = path[start + index];
        destination[length] = 0;
        return length;
    }
}
