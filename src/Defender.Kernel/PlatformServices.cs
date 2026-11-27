using System;
using System.Runtime.InteropServices;

internal enum PlatformServiceState : byte
{
    Stopped,
    Starting,
    Running,
    Stopping,
    Failed
}

internal enum PlatformServiceStartMode : byte
{
    Disabled,
    Manual,
    Automatic
}

internal enum RegistryValueType : byte
{
    String,
    Dword,
    Binary
}

internal enum SystemLogLevel : byte
{
    Information,
    Warning,
    Error,
    Audit
}

[StructLayout(LayoutKind.Sequential)]
internal unsafe struct SystemLogEntry
{
    internal ulong Tick;
    internal SystemLogLevel Level;
    internal fixed byte Component[16];
    internal fixed byte Message[96];
}

[StructLayout(LayoutKind.Sequential)]
internal unsafe struct PlatformServiceSnapshot
{
    internal int ProcessId;
    internal int RuntimeProcessId;
    internal PlatformServiceState State;
    internal PlatformServiceStartMode StartMode;
    internal byte Critical;
    internal byte RestartOnFailure;
    internal byte RestartAttemptCount;
    internal byte RecoveryArmed;
    internal ulong NextRestartTick;
    internal fixed byte Name[24];
    internal fixed byte DisplayName[48];
}

[StructLayout(LayoutKind.Sequential)]
internal unsafe struct RegistryEntrySnapshot
{
    internal RegistryValueType Type;
    internal fixed byte Key[96];
    internal fixed byte Name[40];
    internal fixed byte Value[160];
}

[StructLayout(LayoutKind.Sequential)]
internal unsafe struct InstalledProgramSnapshot
{
    internal byte Installed;
    internal fixed byte Id[40];
    internal fixed byte Version[24];
    internal fixed byte Path[160];
}

[StructLayout(LayoutKind.Sequential)]
internal unsafe struct IpcMessage
{
    internal byte Used;
    internal byte Replied;
    internal ushort Length;
    internal int SenderProcessId;
    internal int RecipientProcessId;
    internal uint CorrelationId;
    internal ulong EnqueuedTick;
    internal ulong SequenceId;
    internal fixed byte Payload[256];
}

[StructLayout(LayoutKind.Sequential)]
internal unsafe struct IpcPort
{
    internal const int MessageBytes = 288;
    internal const int MessageSlots = 64;

    internal byte Used;
    internal byte Public;
    internal ushort Reserved;
    internal int OwnerProcessId;
    internal int RequestTail;
    internal int ReplyTail;
    internal int QueueCount;
    internal fixed byte Name[32];
    internal fixed byte Messages[MessageSlots * MessageBytes];
}

internal static unsafe class SystemLogManager
{
    private const int MaximumEntries = 64;
    private const int FileCapacity = 16384;
    private static SystemLogEntry* s_entries;
    private static byte* s_fileBuffer;
    private static int s_count;
    private static int s_next;

    internal static int Count => s_count;

    internal static bool Initialize()
    {
        s_entries = (SystemLogEntry*)Kernel.AllocateKernelMemory(
            (nuint)(sizeof(SystemLogEntry) * MaximumEntries), 16);
        s_fileBuffer = (byte*)Kernel.AllocateKernelMemory(FileCapacity, 16);
        if (s_entries == null || s_fileBuffer == null) return false;
        PlatformText.Zero((byte*)s_entries, (nuint)(sizeof(SystemLogEntry) * MaximumEntries));
        PlatformText.Zero(s_fileBuffer, FileCapacity);
        s_count = 0;
        s_next = 0;
        Log(SystemLogLevel.Information, "logd", "Structured event log initialized.");
        return true;
    }

    internal static void Log(SystemLogLevel level, string component, string message)
    {
        if (s_entries == null) return;
        SystemLogEntry* entry = &s_entries[s_next];
        *entry = default;
        entry->Tick = Kernel.ClockTicks;
        entry->Level = level;
        PlatformText.Copy(entry->Component, 16, component);
        PlatformText.Copy(entry->Message, 96, message);
        s_next = (s_next + 1) % MaximumEntries;
        if (s_count < MaximumEntries) s_count++;
        Save();
    }

    internal static void Print()
    {
        Kernel.ConsoleWriteLine("TICK       LEVEL  COMPONENT        MESSAGE");
        int first = s_count == MaximumEntries ? s_next : 0;
        for (int index = 0; index < s_count; index++)
        {
            SystemLogEntry* entry = &s_entries[(first + index) % MaximumEntries];
            Kernel.ConsoleWriteUnsigned(entry->Tick); Kernel.ConsoleWrite("  ");
            Kernel.ConsoleWrite(LevelText(entry->Level)); Kernel.ConsoleWrite("  ");
            Kernel.ConsoleWriteAscii(entry->Component, PlatformText.Length(entry->Component, 16)); Kernel.ConsoleWrite("  ");
            Kernel.ConsoleWriteAscii(entry->Message, PlatformText.Length(entry->Message, 96)); Kernel.ConsoleWriteLine("");
        }
    }

    private static string LevelText(SystemLogLevel level)
    {
        return level == SystemLogLevel.Warning ? "WARN " :
            level == SystemLogLevel.Error ? "ERROR" :
            level == SystemLogLevel.Audit ? "AUDIT" : "INFO ";
    }

    private static void Save()
    {
        if (!StorageStack.IsWritable || s_fileBuffer == null) return;
        PlatformText.Zero(s_fileBuffer, FileCapacity);
        int position = 0;
        int first = s_count == MaximumEntries ? s_next : 0;
        for (int index = 0; index < s_count; index++)
        {
            SystemLogEntry* entry = &s_entries[(first + index) % MaximumEntries];
            PlatformText.AppendUnsigned64(s_fileBuffer, FileCapacity, ref position, entry->Tick);
            PlatformText.AppendByte(s_fileBuffer, FileCapacity, ref position, (byte)'|');
            PlatformText.AppendUnsigned(s_fileBuffer, FileCapacity, ref position, (uint)entry->Level);
            PlatformText.AppendByte(s_fileBuffer, FileCapacity, ref position, (byte)'|');
            PlatformText.AppendBytes(s_fileBuffer, FileCapacity, ref position, entry->Component,
                PlatformText.Length(entry->Component, 16));
            PlatformText.AppendByte(s_fileBuffer, FileCapacity, ref position, (byte)'|');
            PlatformText.AppendBytes(s_fileBuffer, FileCapacity, ref position, entry->Message,
                PlatformText.Length(entry->Message, 96));
            PlatformText.AppendByte(s_fileBuffer, FileCapacity, ref position, (byte)'\n');
            if (position >= FileCapacity - 160) break;
        }
        byte* path = stackalloc byte[40];
        int pathLength = PlatformText.Copy(path, 40, "SYSTEM/LOGS/SYSTEM.LOG");
        StorageStack.CreateFile(path, pathLength, s_fileBuffer, FileCapacity, true);
    }
}

internal static unsafe class RtcClock
{
    internal static bool Read(out int year, out int month, out int day,
        out int hour, out int minute, out int second)
    {
        year = month = day = hour = minute = second = 0;
        byte statusB = ReadRegister(0x0B);
        int guard = 100000;
        while ((ReadRegister(0x0A) & 0x80) != 0 && guard-- > 0)
            SpinLock.CpuPauseThunk();
        if (guard <= 0) return false;

        second = ReadRegister(0x00);
        minute = ReadRegister(0x02);
        hour = ReadRegister(0x04);
        day = ReadRegister(0x07);
        month = ReadRegister(0x08);
        year = ReadRegister(0x09);
        if ((statusB & 0x04) == 0)
        {
            second = FromBcd(second);
            minute = FromBcd(minute);
            hour = FromBcd(hour & 0x7F) | (hour & 0x80);
            day = FromBcd(day);
            month = FromBcd(month);
            year = FromBcd(year);
        }
        if ((statusB & 0x02) == 0)
        {
            bool pm = (hour & 0x80) != 0;
            hour &= 0x7F;
            if (pm && hour < 12) hour += 12;
            else if (!pm && hour == 12) hour = 0;
        }
        year += year >= 80 ? 1900 : 2000;
        return month >= 1 && month <= 12 && day >= 1 && day <= 31 &&
            hour >= 0 && hour <= 23 && minute >= 0 && minute <= 59;
    }

    private static byte ReadRegister(byte register)
    {
        Kernel.PortOut8(0x70, (byte)(register | 0x80));
        return Kernel.PortIn8(0x71);
    }

    private static int FromBcd(int value) => (value & 0x0F) + ((value >> 4) * 10);
}

internal static unsafe class HardwareAbstractionLayer
{
    private static int s_pciDevices;
    private static int s_storageControllers;
    private static int s_networkControllers;
    private static int s_audioControllers;
    private static int s_usbControllers;
    private static int s_displayControllers;

    internal static int PciDeviceCount => s_pciDevices;
    internal static int StorageControllerCount => s_storageControllers;
    internal static int NetworkControllerCount => s_networkControllers;
    internal static int AudioControllerCount => s_audioControllers;
    internal static int UsbControllerCount => s_usbControllers;
    internal static int DisplayControllerCount => s_displayControllers;

    internal static void Initialize()
    {
        s_pciDevices = s_storageControllers = s_networkControllers = 0;
        s_audioControllers = s_usbControllers = s_displayControllers = 0;
        PciDeviceCollection* collection = PlatformManager.PciDevices;
        if (collection == null) return;
        s_pciDevices = collection->Count;
        for (int index = 0; index < collection->Count; index++)
        {
            PciDeviceDescriptor* device = &collection->Devices[index];
            if (device->ClassCode == 0x01) s_storageControllers++;
            else if (device->ClassCode == 0x02) s_networkControllers++;
            else if (device->ClassCode == 0x03) s_displayControllers++;
            else if (device->ClassCode == 0x04) s_audioControllers++;
            else if (device->ClassCode == 0x0C && device->Subclass == 0x03) s_usbControllers++;
        }
    }

    internal static void PrintInventory()
    {
        Kernel.ConsoleWrite("HAL PCI devices: "); Kernel.ConsoleWriteUnsigned((ulong)s_pciDevices); Kernel.ConsoleWriteLine("");
        Kernel.ConsoleWrite("Storage controllers: "); Kernel.ConsoleWriteUnsigned((ulong)s_storageControllers); Kernel.ConsoleWriteLine("");
        Kernel.ConsoleWrite("Network controllers: "); Kernel.ConsoleWriteUnsigned((ulong)s_networkControllers); Kernel.ConsoleWriteLine("");
        Kernel.ConsoleWrite("Display controllers: "); Kernel.ConsoleWriteUnsigned((ulong)s_displayControllers); Kernel.ConsoleWriteLine("");
        Kernel.ConsoleWrite("Audio controllers: "); Kernel.ConsoleWriteUnsigned((ulong)s_audioControllers); Kernel.ConsoleWriteLine("");
        Kernel.ConsoleWrite("USB controllers: "); Kernel.ConsoleWriteUnsigned((ulong)s_usbControllers); Kernel.ConsoleWriteLine("");
    }
}

internal static unsafe class SoundManager
{
    private const int ConfigurationCapacity = 256;
    private static int s_volume = 75;
    private static bool s_muted;
    private static bool s_initialized;

    internal static int Volume => s_volume;
    internal static bool Muted => s_muted;
    internal static bool IsInitialized => s_initialized;
    internal static int ControllerCount => HardwareAbstractionLayer.AudioControllerCount;

    internal static void Initialize()
    {
        s_initialized = true;
        byte* path = stackalloc byte[32];
        int pathLength = PlatformText.Copy(path, 32, "CONFIG/SOUND.CFG");
        byte* data = stackalloc byte[ConfigurationCapacity];
        int read;
        if (!StorageStack.ReadFile(path, pathLength, data, ConfigurationCapacity, out read))
        {
            Save();
            return;
        }
        for (int index = 0; index < read; index++)
        {
            if (PlatformText.StartsWith(data + index, read - index, "VOLUME="))
            {
                int value = PlatformText.ParseUnsigned(data + index + 7, read - index - 7);
                if (value >= 0 && value <= 100) s_volume = value;
            }
            else if (PlatformText.StartsWith(data + index, read - index, "MUTED=1")) s_muted = true;
        }
    }

    internal static bool SetVolume(int volume)
    {
        if (volume < 0 || volume > 100) return false;
        s_volume = volume;
        if (volume > 0) s_muted = false;
        Save();
        return true;
    }

    internal static void ToggleMute()
    {
        s_muted = !s_muted;
        Save();
    }

    internal static void Beep(uint frequency, uint durationMilliseconds)
    {
        if (s_muted || s_volume == 0 || frequency < 37 || frequency > 20000) return;
        uint divisor = 1193182U / frequency;
        if (divisor == 0 || divisor > 65535) return;
        Kernel.PortOut8(0x43, 0xB6);
        Kernel.PortOut8(0x42, (byte)divisor);
        Kernel.PortOut8(0x42, (byte)(divisor >> 8));
        byte speaker = Kernel.PortIn8(0x61);
        Kernel.PortOut8(0x61, (byte)(speaker | 0x03));
        ulong target = Kernel.ClockTicks + (durationMilliseconds + 9) / 10;
        while (Kernel.ClockTicks < target) Kernel.WaitForInterrupt();
        Kernel.PortOut8(0x61, (byte)(speaker & 0xFC));
    }

    internal static bool PlayPcmFallback(byte* samples, int sampleBytes, uint sampleRate,
        ushort channels, ushort bitsPerSample)
    {
        if (!s_initialized || s_muted || s_volume == 0 || samples == null || sampleBytes <= 0 ||
            sampleRate < 8000 || sampleRate > 48000 || channels == 0 || channels > 2 ||
            (bitsPerSample != 8 && bitsPerSample != 16)) return false;
        int bytesPerSample = bitsPerSample / 8;
        int frameBytes = bytesPerSample * channels;
        int totalFrames = sampleBytes / frameBytes;
        int maximumFrames = (int)(sampleRate * 60U);
        if (totalFrames > maximumFrames) totalFrames = maximumFrames;
        int windowFrames = (int)(sampleRate / 50U);
        if (windowFrames < 64) windowFrames = 64;
        int frame = 0;
        while (frame < totalFrames)
        {
            int take = totalFrames - frame;
            if (take > windowFrames) take = windowFrames;
            int crossings = 0;
            long magnitude = 0;
            int previous = 0;
            bool previousSet = false;
            for (int index = 0; index < take; index++)
            {
                int sample = 0;
                for (int channel = 0; channel < channels; channel++)
                {
                    int offset = (frame + index) * frameBytes + channel * bytesPerSample;
                    sample += bitsPerSample == 8
                        ? ((int)samples[offset] - 128) << 8
                        : (short)(samples[offset] | samples[offset + 1] << 8);
                }
                sample /= channels;
                magnitude += sample < 0 ? -(long)sample : sample;
                if (previousSet && ((sample < 0 && previous >= 0) || (sample >= 0 && previous < 0))) crossings++;
                previous = sample;
                previousSet = true;
            }
            long average = take == 0 ? 0 : magnitude / take;
            if (average > 256 && crossings > 1)
            {
                uint frequency = (uint)((ulong)crossings * sampleRate / ((uint)take * 2U));
                if (frequency < 37) frequency = 37;
                if (frequency > 12000) frequency = 12000;
                Beep(frequency, 20);
            }
            else
            {
                ulong target = Kernel.ClockTicks + 2;
                while (Kernel.ClockTicks < target) Kernel.WaitForInterrupt();
            }
            frame += take;
        }
        return true;
    }

    internal static void PrintStatus()
    {
        Kernel.ConsoleWrite("Sound volume: "); Kernel.ConsoleWriteUnsigned((ulong)s_volume);
        Kernel.ConsoleWrite(s_muted ? "% (muted)" : "%"); Kernel.ConsoleWriteLine("");
        Kernel.ConsoleWrite("PCI audio controllers: "); Kernel.ConsoleWriteUnsigned((ulong)ControllerCount); Kernel.ConsoleWriteLine("");
        Kernel.ConsoleWriteLine("PC-speaker system tones are operational; HDA/AC97 PCM DMA is a Ring-3 audiod milestone.");
    }

    private static void Save()
    {
        if (!StorageStack.IsWritable) return;
        byte* path = stackalloc byte[32];
        int pathLength = PlatformText.Copy(path, 32, "CONFIG/SOUND.CFG");
        byte* data = stackalloc byte[ConfigurationCapacity];
        for (int index = 0; index < ConfigurationCapacity; index++) data[index] = 0;
        int position = 0;
        PlatformText.Append(data, ConfigurationCapacity, ref position, "VOLUME=");
        PlatformText.AppendUnsigned(data, ConfigurationCapacity, ref position, (uint)s_volume);
        PlatformText.Append(data, ConfigurationCapacity, ref position, "\nMUTED=");
        if (position < ConfigurationCapacity) data[position++] = s_muted ? (byte)'1' : (byte)'0';
        PlatformText.Append(data, ConfigurationCapacity, ref position, "\n");
        StorageStack.CreateFile(path, pathLength, data, ConfigurationCapacity, true);
    }
}

internal static unsafe class UsbManager
{
    private static int s_controllerCount;
    private static int s_attachedDeviceCount;
    private static int s_hidCount;
    private static int s_storageCount;

    internal static int ControllerCount => s_controllerCount;
    internal static int AttachedDeviceCount => s_attachedDeviceCount;
    internal static int HidDeviceCount => s_hidCount;
    internal static int StorageDeviceCount => s_storageCount;
    internal static bool ControllerAvailable => s_controllerCount > 0;

    internal static void Initialize()
    {
        s_controllerCount = HardwareAbstractionLayer.UsbControllerCount;
        // PCI host-controller inventory is implemented. Command/event rings,
        // descriptor enumeration, hubs, HID, and USB mass-storage transports are not.
        s_attachedDeviceCount = 0;
        s_hidCount = 0;
        s_storageCount = 0;
    }


    internal static void PrintStatus()
    {
        Kernel.ConsoleWrite("USB host controllers: "); Kernel.ConsoleWriteUnsigned((ulong)s_controllerCount); Kernel.ConsoleWriteLine("");
        Kernel.ConsoleWrite("Enumerated USB devices: "); Kernel.ConsoleWriteUnsigned((ulong)s_attachedDeviceCount); Kernel.ConsoleWriteLine("");
        if (s_controllerCount > 0)
            Kernel.ConsoleWriteLine("PCI USB controller inventory is active; no USB class driver is installed or started.");
        else Kernel.ConsoleWriteLine("No supported PCI USB host controller was detected.");
    }
}

internal static unsafe class IpcManager
{
    internal const int TrustedKernelBrokerId = int.MaxValue; // never a normal allocated process ID
    private const int ConnectedClientsPerPort = UserProcessLimits.MaximumProcesses + 1;
    private static int* s_connections;
    private const int MaximumPorts = 64;
    private const int MaximumNameLength = 31;
    private const int MaximumMessagesPerPort = IpcPort.MessageSlots;
    private const int MaximumRequestsPerPort = IpcPort.MessageSlots / 2;
    private const int MaximumRepliesPerPort = IpcPort.MessageSlots / 2;
    // TimerClock advances at 100 Hz. Retain late replies for five minutes so a
    // timed-out caller can be diagnosed without allowing an abandoned queue to
    // remain full for the rest of the boot.
    private const ulong ReplyRetentionTicks = 30000UL;
    private static IpcPort* s_ports;
    private static SpinLock s_lock;
    private static ulong s_nextSequence;

    internal static bool Initialize()
    {
        if (sizeof(IpcMessage) != IpcPort.MessageBytes)
        {
            SystemLogManager.Log(SystemLogLevel.Error, "ipc",
                "IPC message layout does not match its fixed queue storage.");
            return false;
        }
        s_ports = (IpcPort*)Kernel.AllocateKernelMemory((nuint)(sizeof(IpcPort) * MaximumPorts), 16);
        if (s_ports == null) return false;
        s_connections = (int*)Kernel.AllocateKernelMemory(
            (nuint)(MaximumPorts * ConnectedClientsPerPort * sizeof(int)), 16);
        if (s_connections == null)
        {
            Kernel.FreeKernelMemory(s_ports);s_ports = null;return false;
        }
        PlatformText.Zero((byte*)s_connections,
            (nuint)(MaximumPorts * ConnectedClientsPerPort * sizeof(int)));
        PlatformText.Zero((byte*)s_ports, (nuint)(sizeof(IpcPort) * MaximumPorts));
        s_nextSequence = 0;
        return true;
    }

    internal static int CreatePort(int ownerProcessId, byte* name, int nameLength, bool isPublic)
    {
        if (s_ports == null || ownerProcessId <= 0 || name == null || nameLength <= 0 ||
            nameLength > MaximumNameLength) return -22;
        s_lock.Enter();
        for (int index = 0; index < MaximumPorts; index++)
        {
            if (s_ports[index].Used != 0 && PlatformText.Equals(s_ports[index].Name,
                PlatformText.Length(s_ports[index].Name, 32), name, nameLength))
            {
                s_lock.Exit();
                return -17;
            }
        }
        for (int index = 0; index < MaximumPorts; index++)
        {
            IpcPort* port = &s_ports[index];
            if (port->Used != 0) continue;
            *port = default;
            // Handles are reused: revoke ALL previously connected process IDs.
            for (int c = 0; c < ConnectedClientsPerPort; c++)
                s_connections[index * ConnectedClientsPerPort + c] = 0;
            port->Used = 1;
            port->Public = isPublic ? (byte)1 : (byte)0;
            port->OwnerProcessId = ownerProcessId;
            for (int n = 0; n < nameLength; n++) port->Name[n] = name[n];
            port->Name[nameLength] = 0;
            s_lock.Exit();
            return index + 1;
        }
        s_lock.Exit();
        return -28;
    }

    internal static int ConnectPort(int processId, byte* name, int nameLength)
    {
        if (s_ports == null || processId <= 0 || name == null || nameLength <= 0 ||
            nameLength > MaximumNameLength) return -22;
        s_lock.Enter();
        for (int index = 0; index < MaximumPorts; index++)
        {
            IpcPort* port = &s_ports[index];
            if (port->Used == 0 || !PlatformText.Equals(port->Name,
                PlatformText.Length(port->Name, 32), name, nameLength)) continue;
            if (port->OwnerProcessId != processId)
            {
                if (port->Public == 0)
                { s_lock.Exit();return -13; }
                if (!GrantConnectionLocked(index, processId))
                { s_lock.Exit();return -28; }
            }
            s_lock.Exit();
            return index + 1;
        }
        s_lock.Exit();
        return -2;
    }

    // Only registered, independently authenticated compatibility providers
    // may grant kernel broker access; arbitrary user processes cannot claim
    // the reserved broker identity through ordinary ConnectPort syscalls.
    internal static bool GrantTrustedBrokerAccess(int ownerProcessId, int handle)
    {
        if (s_connections == null || handle <= 0 || handle > MaximumPorts) return false;
        s_lock.Enter();
        IpcPort* port = &s_ports[handle - 1];
        bool granted = port->Used != 0 && port->OwnerProcessId == ownerProcessId &&
            port->Public != 0 && GrantConnectionLocked(handle - 1, TrustedKernelBrokerId);
        s_lock.Exit();
        return granted;
    }

    private static bool GrantConnectionLocked(int index, int processId)
    {
        if (s_connections == null || index < 0 || index >= MaximumPorts || processId <= 0)
            return false;
        int free = -1;
        for (int c = 0; c < ConnectedClientsPerPort; c++)
        {
            int* connection = &s_connections[index * ConnectedClientsPerPort + c];
            if (*connection == processId) return true;
            if (*connection == 0 && free < 0) free = c;
        }
        if (free < 0) return false;
        s_connections[index * ConnectedClientsPerPort + free] = processId;
        return true;
    }

    internal static int Send(int processId, int handle, byte* payload, int length, uint correlationId)
    {
        if (!ValidateMessageArguments(processId, handle, payload, length)) return -22;
        s_lock.Enter();
        IpcPort* port = &s_ports[handle - 1];
        if (!CanAccessPort(port, processId))
        {
            s_lock.Exit();
            return -13;
        }
        PruneExpiredRepliesLocked(port, Kernel.ClockTicks);
        int result = EnqueueLocked(port, processId, port->OwnerProcessId, false,
            payload, length, correlationId);
        s_lock.Exit();
        return result;
    }

    internal static int Reply(int processId, int handle, int recipientProcessId,
        byte* payload, int length, uint correlationId)
    {
        if (!ValidateMessageArguments(processId, handle, payload, length) || recipientProcessId <= 0)
            return -22;
        s_lock.Enter();
        IpcPort* port = &s_ports[handle - 1];
        if (port->Used == 0 || port->OwnerProcessId != processId)
        {
            s_lock.Exit();
            return -13;
        }
        PruneExpiredRepliesLocked(port, Kernel.ClockTicks);
        int result = EnqueueLocked(port, processId, recipientProcessId, true,
            payload, length, correlationId);
        s_lock.Exit();
        return result;
    }

    internal static int Receive(int processId, int handle, byte* destination, int capacity,
        out int senderProcessId, out uint correlationId)
    {
        senderProcessId = 0;
        correlationId = 0;
        if (!ValidateReceiveArguments(processId, handle, destination, capacity)) return -22;
        s_lock.Enter();
        IpcPort* port = &s_ports[handle - 1];
        if (!CanAccessPort(port, processId))
        {
            s_lock.Exit();
            return -13;
        }
        PruneExpiredRepliesLocked(port, Kernel.ClockTicks);
        int slot = FindMessageLocked(port, processId, 0, 0, 0, 0, false);
        int result = CopyAndRemoveLocked(port, slot, destination, capacity,
            out senderProcessId, out correlationId);
        s_lock.Exit();
        return result;
    }

    // A runtime provider port is shared by every calling process. This selector
    // removes only the exact reply belonging to the expected provider, caller,
    // command, 32-bit transport correlation and 64-bit operation identifier.
    // Unrelated replies remain in the queue for their owners.
    internal static int ReceiveCorrelatedReply(int processId, int handle,
        int expectedSenderProcessId, uint expectedCorrelationId, byte expectedCommand,
        ulong expectedOperationId, byte* destination, int capacity,
        out int senderProcessId, out uint correlationId)
    {
        senderProcessId = 0;
        correlationId = 0;
        if (!ValidateReceiveArguments(processId, handle, destination, capacity) ||
            expectedSenderProcessId <= 0 || expectedOperationId == 0) return -22;
        s_lock.Enter();
        IpcPort* port = &s_ports[handle - 1];
        if (!CanAccessPort(port, processId))
        {
            s_lock.Exit();
            return -13;
        }
        PruneExpiredRepliesLocked(port, Kernel.ClockTicks);
        int slot = FindMessageLocked(port, processId, expectedSenderProcessId,
            expectedCorrelationId, expectedCommand, expectedOperationId, true);
        int result = CopyAndRemoveLocked(port, slot, destination, capacity,
            out senderProcessId, out correlationId);
        s_lock.Exit();
        return result;
    }

    internal static int DiscardCorrelatedReplies(int processId, int handle,
        int expectedSenderProcessId, uint expectedCorrelationId, byte expectedCommand,
        ulong expectedOperationId)
    {
        if (s_ports == null || processId <= 0 || handle <= 0 || handle > MaximumPorts ||
            expectedSenderProcessId <= 0 || expectedOperationId == 0) return -22;
        int removed = 0;
        s_lock.Enter();
        IpcPort* port = &s_ports[handle - 1];
        if (!CanAccessPort(port, processId))
        {
            s_lock.Exit();
            return -13;
        }
        IpcMessage* messages = (IpcMessage*)port->Messages;
        for (int slot = 0; slot < MaximumMessagesPerPort; slot++)
        {
            IpcMessage* candidate = &messages[slot];
            if (!MatchesCorrelatedReply(port, candidate, processId, expectedSenderProcessId,
                expectedCorrelationId, expectedCommand, expectedOperationId)) continue;
            *candidate = default;
            if (port->QueueCount > 0) port->QueueCount--;
            removed++;
        }
        s_lock.Exit();
        return removed;
    }

    internal static bool IsOwnedPublicPort(int processId, int handle)
    {
        if (s_ports == null || processId <= 0 || handle <= 0 || handle > MaximumPorts) return false;
        s_lock.Enter();
        IpcPort* port = &s_ports[handle - 1];
        bool valid = port->Used != 0 && port->OwnerProcessId == processId && port->Public != 0;
        s_lock.Exit();
        return valid;
    }

    internal static void CloseProcessPorts(int processId)
    {
        if (s_ports == null || processId <= 0) return;
        DefenderWindowsRuntimeServiceProxy.CloseProcess(processId);
        DefenderMacRuntimeServiceProxy.CloseProcess(processId);
        s_lock.Enter();
        for (int index = 0; index < MaximumPorts; index++)
        {
            IpcPort* port = &s_ports[index];
            if (port->Used == 0) continue;
            if (port->OwnerProcessId == processId)
            {
                *port = default;
                for (int c = 0; c < ConnectedClientsPerPort; c++)
                    s_connections[index * ConnectedClientsPerPort + c] = 0;
                continue;
            }
            for (int c = 0; c < ConnectedClientsPerPort; c++)
                if (s_connections[index * ConnectedClientsPerPort + c] == processId)
                    s_connections[index * ConnectedClientsPerPort + c] = 0;
            IpcMessage* messages = (IpcMessage*)port->Messages;
            for (int slot = 0; slot < MaximumMessagesPerPort; slot++)
            {
                IpcMessage* message = &messages[slot];
                if (message->Used == 0 ||
                    (message->SenderProcessId != processId && message->RecipientProcessId != processId)) continue;
                *message = default;
                if (port->QueueCount > 0) port->QueueCount--;
            }
        }
        s_lock.Exit();
    }

    internal static void PrintStatus()
    {
        int ports = 0;
        int messages = 0;
        int replies = 0;
        if (s_ports != null)
        {
            s_lock.Enter();
            for (int index = 0; index < MaximumPorts; index++)
            {
                IpcPort* port = &s_ports[index];
                if (port->Used == 0) continue;
                ports++;
                messages += port->QueueCount;
                IpcMessage* queue = (IpcMessage*)port->Messages;
                for (int slot = 0; slot < MaximumMessagesPerPort; slot++)
                    if (queue[slot].Used != 0 && queue[slot].Replied != 0) replies++;
            }
            s_lock.Exit();
        }
        Kernel.ConsoleWrite("IPC ports: "); Kernel.ConsoleWriteUnsigned((ulong)ports);
        Kernel.ConsoleWrite(" queued messages: "); Kernel.ConsoleWriteUnsigned((ulong)messages);
        Kernel.ConsoleWrite(" replies: "); Kernel.ConsoleWriteUnsigned((ulong)replies); Kernel.ConsoleWriteLine("");
    }

    private static bool ValidateMessageArguments(int processId, int handle, byte* payload, int length)
    {
        return s_ports != null && processId > 0 && handle > 0 && handle <= MaximumPorts &&
            length >= 0 && length <= 256 && (payload != null || length == 0);
    }

    private static bool ValidateReceiveArguments(int processId, int handle, byte* destination, int capacity)
    {
        return s_ports != null && processId > 0 && handle > 0 && handle <= MaximumPorts &&
            capacity >= 0 && (destination != null || capacity == 0);
    }

    private static bool CanAccessPort(IpcPort* port, int processId)
    {
        if (port == null || port->Used == 0 || processId <= 0) return false;
        if (processId == port->OwnerProcessId) return true;
        if (port->Public == 0 || s_connections == null) return false;
        int index = (int)(port - s_ports);
        if (index < 0 || index >= MaximumPorts) return false;
        for (int c = 0; c < ConnectedClientsPerPort; c++)
            if (s_connections[index * ConnectedClientsPerPort + c] == processId) return true;
        return false;
    }

    private static int EnqueueLocked(IpcPort* port, int senderProcessId, int recipientProcessId,
        bool replied, byte* payload, int length, uint correlationId)
    {
        if (port->QueueCount >= MaximumMessagesPerPort) return -11;
        IpcMessage* messages = (IpcMessage*)port->Messages;
        int partitionStart = replied ? MaximumRequestsPerPort : 0;
        int partitionLength = replied ? MaximumRepliesPerPort : MaximumRequestsPerPort;
        int tail = replied ? port->ReplyTail : port->RequestTail;
        if (tail < 0 || tail >= partitionLength) tail = 0;
        int slot = -1;
        for (int offset = 0; offset < partitionLength; offset++)
        {
            int candidate = partitionStart + ((tail + offset) % partitionLength);
            if (messages[candidate].Used == 0) { slot = candidate; break; }
        }
        if (slot < 0) return -11;
        IpcMessage* message = &messages[slot];
        *message = default;
        message->Used = 1;
        message->Replied = replied ? (byte)1 : (byte)0;
        message->Length = (ushort)length;
        message->SenderProcessId = senderProcessId;
        message->RecipientProcessId = recipientProcessId;
        message->CorrelationId = correlationId;
        message->EnqueuedTick = Kernel.ClockTicks;
        s_nextSequence++;
        if (s_nextSequence == 0) s_nextSequence = 1;
        message->SequenceId = s_nextSequence;
        for (int index = 0; index < length; index++) message->Payload[index] = payload[index];
        int nextTail = ((slot - partitionStart) + 1) % partitionLength;
        if (replied) port->ReplyTail = nextTail;
        else port->RequestTail = nextTail;
        port->QueueCount++;
        return length;
    }

    private static int FindMessageLocked(IpcPort* port, int processId,
        int expectedSenderProcessId, uint expectedCorrelationId, byte expectedCommand,
        ulong expectedOperationId, bool correlatedReply)
    {
        if (port->QueueCount == 0) return -1;
        IpcMessage* messages = (IpcMessage*)port->Messages;
        int first = correlatedReply || processId != port->OwnerProcessId ? MaximumRequestsPerPort : 0;
        int count = correlatedReply || processId != port->OwnerProcessId ? MaximumRepliesPerPort : MaximumRequestsPerPort;
        int selected = -1;
        ulong selectedSequence = ulong.MaxValue;
        for (int offset = 0; offset < count; offset++)
        {
            int slot = first + offset;
            IpcMessage* candidate = &messages[slot];
            if (candidate->Used == 0) continue;
            if (correlatedReply)
            {
                if (MatchesCorrelatedReply(port, candidate, processId, expectedSenderProcessId,
                    expectedCorrelationId, expectedCommand, expectedOperationId) &&
                    (selected < 0 || candidate->SequenceId < selectedSequence))
                {
                    selected = slot;
                    selectedSequence = candidate->SequenceId;
                }
                continue;
            }
            bool forOwner = processId == port->OwnerProcessId && candidate->Replied == 0 &&
                candidate->RecipientProcessId == processId;
            bool forClient = processId != port->OwnerProcessId && candidate->Replied != 0 &&
                candidate->RecipientProcessId == processId;
            if ((forOwner || forClient) && (selected < 0 || candidate->SequenceId < selectedSequence))
            {
                selected = slot;
                selectedSequence = candidate->SequenceId;
            }
        }
        return selected;
    }

    private static bool MatchesCorrelatedReply(IpcPort* port, IpcMessage* candidate,
        int processId, int expectedSenderProcessId, uint expectedCorrelationId,
        byte expectedCommand, ulong expectedOperationId)
    {
        if (candidate == null || candidate->Used == 0 || candidate->Replied == 0 ||
            processId == port->OwnerProcessId || candidate->RecipientProcessId != processId ||
            candidate->SenderProcessId != expectedSenderProcessId ||
            candidate->CorrelationId != expectedCorrelationId || candidate->Length < 24) return false;
        return candidate->Payload[6] == expectedCommand &&
            Read64(candidate->Payload + 16) == expectedOperationId;
    }

    private static int CopyAndRemoveLocked(IpcPort* port, int slot, byte* destination, int capacity,
        out int senderProcessId, out uint correlationId)
    {
        senderProcessId = 0;
        correlationId = 0;
        if (slot < 0) return -11;
        IpcMessage* messages = (IpcMessage*)port->Messages;
        IpcMessage* message = &messages[slot];
        int length = message->Length;
        if (capacity < length) return -90;
        for (int index = 0; index < length; index++) destination[index] = message->Payload[index];
        senderProcessId = message->SenderProcessId;
        correlationId = message->CorrelationId;
        *message = default;
        if (port->QueueCount > 0) port->QueueCount--;
        return length;
    }

    private static void PruneExpiredRepliesLocked(IpcPort* port, ulong now)
    {
        if (port == null || port->QueueCount == 0) return;
        IpcMessage* messages = (IpcMessage*)port->Messages;
        for (int slot = 0; slot < MaximumMessagesPerPort; slot++)
        {
            IpcMessage* message = &messages[slot];
            if (message->Used == 0 || message->Replied == 0) continue;
            ulong age = now >= message->EnqueuedTick ? now - message->EnqueuedTick : ulong.MaxValue;
            if (age <= ReplyRetentionTicks) continue;
            *message = default;
            if (port->QueueCount > 0) port->QueueCount--;
        }
    }

    private static ulong Read64(byte* value)
    {
        ulong output = 0;
        for (int index = 0; index < 8; index++) output |= (ulong)value[index] << (index * 8);
        return output;
    }
}

internal static unsafe class SystemRegistry
{
    private const int MaximumEntries = 96;
    private const int FileCapacity = 32768;
    private static RegistryEntrySnapshot* s_entries;
    private static byte* s_fileBuffer;
    private static int s_entryCount;

    internal static int EntryCount => s_entryCount;

    internal static bool Initialize()
    {
        s_entries = (RegistryEntrySnapshot*)Kernel.AllocateKernelMemory(
            (nuint)(sizeof(RegistryEntrySnapshot) * MaximumEntries), 16);
        s_fileBuffer = (byte*)Kernel.AllocateKernelMemory(FileCapacity, 16);
        if (s_entries == null || s_fileBuffer == null) return false;
        PlatformText.Zero((byte*)s_entries, (nuint)(sizeof(RegistryEntrySnapshot) * MaximumEntries));
        PlatformText.Zero(s_fileBuffer, FileCapacity);
        Load();
        SeedDefaults();
        return true;
    }

    internal static bool GetEntry(int index, RegistryEntrySnapshot* destination)
    {
        if (destination == null || index < 0 || index >= s_entryCount) return false;
        *destination = s_entries[index];
        return true;
    }

    internal static bool TryGetValue(byte* key, int keyLength, byte* name, int nameLength,
        RegistryEntrySnapshot* destination)
    {
        if (s_entries == null || key == null || keyLength <= 0 || name == null || nameLength <= 0 ||
            destination == null) return false;
        for (int index = 0; index < s_entryCount; index++)
        {
            RegistryEntrySnapshot* entry = &s_entries[index];
            if (!PlatformText.Equals(entry->Key, PlatformText.Length(entry->Key, 96), key, keyLength) ||
                !PlatformText.Equals(entry->Name, PlatformText.Length(entry->Name, 40), name, nameLength)) continue;
            *destination = *entry;
            return true;
        }
        return false;
    }

    internal static bool SetValue(byte* key, int keyLength, byte* name, int nameLength,
        RegistryValueType type, byte* value, int valueLength)
    {
        return SetValueCore(key, keyLength, name, nameLength, type, value, valueLength, true);
    }

    internal static bool ImportValue(byte* key, int keyLength, byte* name, int nameLength,
        RegistryValueType type, byte* value, int valueLength)
    {
        return SetValueCore(key, keyLength, name, nameLength, type, value, valueLength, false);
    }

    private static bool SetValueCore(byte* key, int keyLength, byte* name, int nameLength,
        RegistryValueType type, byte* value, int valueLength, bool persist)
    {
        if (s_entries == null || key == null || keyLength <= 0 || keyLength > 95 ||
            name == null || nameLength <= 0 || nameLength > 39 || value == null || valueLength < 0 || valueLength > 159)
            return false;
        int slot = -1;
        for (int index = 0; index < s_entryCount; index++)
        {
            if (PlatformText.Equals(s_entries[index].Key, PlatformText.Length(s_entries[index].Key, 96), key, keyLength) &&
                PlatformText.Equals(s_entries[index].Name, PlatformText.Length(s_entries[index].Name, 40), name, nameLength))
            {
                slot = index;
                break;
            }
        }
        if (slot < 0)
        {
            if (s_entryCount >= MaximumEntries) return false;
            slot = s_entryCount++;
            s_entries[slot] = default;
        }
        RegistryEntrySnapshot* entry = &s_entries[slot];
        entry->Type = type;
        PlatformText.CopyBytes(entry->Key, 96, key, keyLength);
        PlatformText.CopyBytes(entry->Name, 40, name, nameLength);
        PlatformText.CopyBytes(entry->Value, 160, value, valueLength);
        return !persist || Save();
    }

    internal static bool DeleteValue(byte* key, int keyLength, byte* name, int nameLength)
    {
        if (s_entries == null) return false;
        for (int index = 0; index < s_entryCount; index++)
        {
            RegistryEntrySnapshot* entry = &s_entries[index];
            if (!PlatformText.Equals(entry->Key, PlatformText.Length(entry->Key, 96), key, keyLength) ||
                !PlatformText.Equals(entry->Name, PlatformText.Length(entry->Name, 40), name, nameLength)) continue;
            for (int move = index; move < s_entryCount - 1; move++) s_entries[move] = s_entries[move + 1];
            s_entryCount--;
            s_entries[s_entryCount] = default;
            return Save();
        }
        return false;
    }

    internal static void Print(byte* keyPrefix, int keyPrefixLength)
    {
        for (int index = 0; index < s_entryCount; index++)
        {
            RegistryEntrySnapshot* entry = &s_entries[index];
            int keyLength = PlatformText.Length(entry->Key, 96);
            if (keyPrefix != null && keyPrefixLength > 0 &&
                !PlatformText.StartsWithBytes(entry->Key, keyLength, keyPrefix, keyPrefixLength)) continue;
            Kernel.ConsoleWriteAscii(entry->Key, keyLength);
            Kernel.ConsoleWrite("\\");
            Kernel.ConsoleWriteAscii(entry->Name, PlatformText.Length(entry->Name, 40));
            Kernel.ConsoleWrite(" = ");
            Kernel.ConsoleWriteAscii(entry->Value, PlatformText.Length(entry->Value, 160));
            Kernel.ConsoleWriteLine("");
        }
    }

    private static void Load()
    {
        s_entryCount = 0;
        if (!StorageStack.IsMounted) return;
        byte* path = stackalloc byte[32];
        int hivePathLength = PlatformText.Copy(path, 32, "CONFIG/SYSTEM.HIV");
        if (WindowsRegistryHiveRuntime.TryImport(path, hivePathLength)) return;
        int pathLength = PlatformText.Copy(path, 32, "CONFIG/REGISTRY.CFG");
        byte* file = s_fileBuffer;
        if (file == null) return;
        PlatformText.Zero(file, FileCapacity);
        int read;
        if (!StorageStack.ReadFile(path, pathLength, file, FileCapacity, out read)) return;
        int position = 0;
        while (position < read && s_entryCount < MaximumEntries)
        {
            int lineStart = position;
            while (position < read && file[position] != (byte)'\n' && file[position] != 0) position++;
            int lineLength = position - lineStart;
            if (lineLength > 0) ParseLine(file + lineStart, lineLength);
            while (position < read && (file[position] == (byte)'\n' || file[position] == (byte)'\r')) position++;
            if (position < read && file[position] == 0) break;
        }
    }

    private static void ParseLine(byte* line, int length)
    {
        int first = PlatformText.IndexOf(line, length, (byte)'|', 0);
        int second = first < 0 ? -1 : PlatformText.IndexOf(line, length, (byte)'|', first + 1);
        int third = second < 0 ? -1 : PlatformText.IndexOf(line, length, (byte)'|', second + 1);
        if (first <= 0 || second <= first + 1 || third <= second + 1 || third >= length - 1) return;
        int type = PlatformText.ParseUnsigned(line, first);
        if (type < 0 || type > 2) return;
        RegistryEntrySnapshot* entry = &s_entries[s_entryCount++];
        *entry = default;
        entry->Type = (RegistryValueType)type;
        PlatformText.CopyBytes(entry->Key, 96, line + first + 1, second - first - 1);
        PlatformText.CopyBytes(entry->Name, 40, line + second + 1, third - second - 1);
        PlatformText.CopyBytes(entry->Value, 160, line + third + 1, length - third - 1);
    }

    private static bool Save()
    {
        if (!StorageStack.IsWritable) return true;
        byte* path = stackalloc byte[32];
        int pathLength = PlatformText.Copy(path, 32, "CONFIG/REGISTRY.CFG");
        byte* file = s_fileBuffer;
        if (file == null) return false;
        PlatformText.Zero(file, FileCapacity);
        int position = 0;
        for (int index = 0; index < s_entryCount; index++)
        {
            RegistryEntrySnapshot* entry = &s_entries[index];
            PlatformText.AppendUnsigned(file, FileCapacity, ref position, (uint)entry->Type);
            PlatformText.AppendByte(file, FileCapacity, ref position, (byte)'|');
            PlatformText.AppendBytes(file, FileCapacity, ref position, entry->Key, PlatformText.Length(entry->Key, 96));
            PlatformText.AppendByte(file, FileCapacity, ref position, (byte)'|');
            PlatformText.AppendBytes(file, FileCapacity, ref position, entry->Name, PlatformText.Length(entry->Name, 40));
            PlatformText.AppendByte(file, FileCapacity, ref position, (byte)'|');
            PlatformText.AppendBytes(file, FileCapacity, ref position, entry->Value, PlatformText.Length(entry->Value, 160));
            PlatformText.AppendByte(file, FileCapacity, ref position, (byte)'\n');
        }
        bool textSaved = StorageStack.CreateFile(path, pathLength, file, position, true) == StorageOperationResult.Success;
        byte* hivePath = stackalloc byte[32];
        int hivePathLength = PlatformText.Copy(hivePath, 32, "CONFIG/SYSTEM.HIV");
        bool hiveSaved = WindowsRegistryHiveRuntime.Export(hivePath, hivePathLength);
        return textSaved && hiveSaved;
    }

    private static void SeedDefaults()
    {
        bool freshRegistry = s_entryCount == 0;
        // Publish the canonical FUSION OS registry identity on fresh and upgraded
        // systems. Historical keys are kept only if already persisted so older
        // signed providers and installed applications can still resolve them.
        SetLiteral("HKLM\\Software\\FusionOS", "ProductName", "FUSION OS");
        SetLiteral("HKLM\\Software\\FusionOS", "Version", "0.62.0");
        if (!freshRegistry) return;
        SetLiteral("HKLM\\System\\CurrentControlSet\\Services", "Manager", "svcmgr");
        SetLiteral("HKCU\\Control Panel\\Desktop", "WallpaperStyle", "Fit");
        SetLiteral("HKCU\\Control Panel\\Sound", "Volume", "75");
    }

    private static void SetLiteral(string keyText, string nameText, string valueText)
    {
        byte* key = stackalloc byte[96];
        byte* name = stackalloc byte[40];
        byte* value = stackalloc byte[160];
        int keyLength = PlatformText.Copy(key, 96, keyText);
        int nameLength = PlatformText.Copy(name, 40, nameText);
        int valueLength = PlatformText.Copy(value, 160, valueText);
        SetValue(key, keyLength, name, nameLength, RegistryValueType.String, value, valueLength);
    }
}

internal static unsafe class ServiceManager
{
    private const int MaximumServices = 48;
    private const int ConfigurationCapacity = 4096;
    private const ulong RestartBaseDelayTicks = 500UL;
    private const ulong RestartMaximumDelayTicks = 30000UL;
    private const byte MaximumRestartAttempts = 12;
    private static PlatformServiceSnapshot* s_services;
    private static int s_serviceCount;
    private static ulong s_lastHealthCheck;

    internal static int Count => s_serviceCount;

    internal static bool Initialize()
    {
        s_services = (PlatformServiceSnapshot*)Kernel.AllocateKernelMemory(
            (nuint)(sizeof(PlatformServiceSnapshot) * MaximumServices), 16);
        if (s_services == null) return false;
        PlatformText.Zero((byte*)s_services, (nuint)(sizeof(PlatformServiceSnapshot) * MaximumServices));
        Add("logd", "Structured System Log", true, true);
        Add("netd", "Network Configuration Service", true, true);
        Add("firewalld", "Firewall Policy Service", true, true);
        Add("packaged", "Package Transaction Service", true, true);
        Add("sessiond", "Login and Session Service", true, true);
        Add("displayd", "FUSION Display Server", true, true);
        Add("compositord", "FUSION Compositor", true, true);
        Add("shelld", "Fusion Fusion Shell", true, true);
        Add("portald", "Application Permission Portal", true, true);
        Add("notifyd", "Notification Center Service", true, true);
        Add("driverd", "Device and Driver Service", true, true);
        Add("volumed", "Volume and Partition Service", true, true);
        Add("desktopd", "Desktop Configuration Service", true, true);
        Add("timed", "Network Time Service", true, false);
        Add("audiod", "Audio Service", true, false);
        Add("browserd", "Browser Network Broker", true, false);
        Add("updated", "Secure Update Service", false, false);
        Add("sshd", "Secure Shell Server", false, false);
        Add("mediad", "Media Inspection Service", false, false);
        Add("smbd", "SMB 2/3 File Server", false, false);
        Add("nfsd", "NFS v4 File Server", false, false);
        Add("atalkd", "AppleTalk DDP Service", false, false);
        Add("afpd", "Apple Filing Protocol Server", false, false);
        Add("ftpd", "FTP Server", false, false);
        Add("cupsd", "Print Spooler and Driver Pipeline", false, false);
        Add("ippd", "Internet Printing Protocol Service", false, false);
        Add("wincompat", "Windows Compatibility Runtime", false, false);
        Add("linuxcompat", "Linux Compatibility Runtime", false, false);
        Add("androidd", "Android ART/Bionic/Binder Runtime", false, false);
        Add("darwind", "macOS/Darwin Compatibility Runtime", false, false);
        Add("graphicsrt", "Linux GUI and GPU Compatibility Runtime", false, false);
        Add("pipewired", "PipeWire Compatibility Audio Runtime", false, false);
        Add("camerad", "Camera and Media Device Compatibility Runtime", false, false);
        Add("usbguardd", "USB Device Policy and Class Runtime", false, false);
        Add("identityd", "Enterprise Kerberos/LDAP/AD Identity Runtime", false, false);
        LoadConfiguration();
        for (int index = 0; index < s_serviceCount; index++)
            if (s_services[index].StartMode == PlatformServiceStartMode.Automatic) Start(index);
        s_lastHealthCheck = Kernel.ClockTicks;
        return true;
    }

    internal static bool GetSnapshot(int index, PlatformServiceSnapshot* destination)
    {
        if (destination == null || index < 0 || index >= s_serviceCount) return false;
        *destination = s_services[index];
        return true;
    }

    internal static bool Start(int index)
    {
        return StartCore(index, false);
    }

    private static bool StartCore(int index, bool recoveryAttempt)
    {
        if (index < 0 || index >= s_serviceCount) return false;
        PlatformServiceSnapshot* service = &s_services[index];
        if (service->StartMode == PlatformServiceStartMode.Disabled) return false;
        if (service->State == PlatformServiceState.Running) return true;
        service->State = PlatformServiceState.Starting;
        bool ready = true;
        if (PlatformText.EqualsLiteral(service->Name, PlatformText.Length(service->Name, 24), "netd")) ready = NetworkStack.IsInitialized;
        else if (PlatformText.EqualsLiteral(service->Name, PlatformText.Length(service->Name, 24), "packaged")) ready = StorageStack.IsMounted;
        else if (PlatformText.EqualsLiteral(service->Name, PlatformText.Length(service->Name, 24), "audiod")) ready = SoundManager.IsInitialized;
        else if (PlatformText.EqualsLiteral(service->Name, PlatformText.Length(service->Name, 24), "displayd")) ready = Kernel.FusionDisplayReady;
        else if (PlatformText.EqualsLiteral(service->Name, PlatformText.Length(service->Name, 24), "compositord")) ready = Kernel.FusionDisplayReady;
        else if (PlatformText.EqualsLiteral(service->Name, PlatformText.Length(service->Name, 24), "shelld")) ready = Kernel.FusionShellReady;
        else if (PlatformText.EqualsLiteral(service->Name, PlatformText.Length(service->Name, 24), "portald")) ready = Kernel.FusionPortalReady;
        else if (PlatformText.EqualsLiteral(service->Name, PlatformText.Length(service->Name, 24), "notifyd")) ready = Kernel.FusionNotificationReady;
        else if (PlatformText.EqualsLiteral(service->Name, PlatformText.Length(service->Name, 24), "driverd")) ready = DefenderDriverService.Ready;
        else if (PlatformText.EqualsLiteral(service->Name, PlatformText.Length(service->Name, 24), "volumed")) ready = PartitionManagerRuntime.Ready;
        else if (PlatformText.EqualsLiteral(service->Name, PlatformText.Length(service->Name, 24), "sessiond")) ready = Kernel.FusionSessionReady;
        else if (PlatformText.EqualsLiteral(service->Name, PlatformText.Length(service->Name, 24), "sshd")) ready = NativeApplicationServices.SecureShellProviderReady;
        else if (PlatformText.EqualsLiteral(service->Name, PlatformText.Length(service->Name, 24), "mediad")) ready = true;
        else if (DefenderUniversalServiceRuntime.IsManaged(service->Name,
            PlatformText.Length(service->Name, 24)))
        {
            ready = DefenderUniversalServiceRuntime.Start(service->Name,
                PlatformText.Length(service->Name, 24), out int runtimeProcessId);
            service->RuntimeProcessId = ready ? runtimeProcessId : 0;
        }
        service->State = ready ? PlatformServiceState.Running : PlatformServiceState.Failed;
        if (ready)
        {
            service->RestartAttemptCount = 0;
            service->RecoveryArmed = service->RestartOnFailure;
            service->NextRestartTick = 0;
            RegisterRing3DesktopService(service);
        }
        else if (recoveryAttempt)
        {
            ScheduleRestart(service);
        }
        else
        {
            // A manual launch failure, including an optional engine that was
            // not staged, must not become an unbounded retry loop. Recovery is
            // armed only after a service has entered the running state.
            service->RestartAttemptCount = 0;
            service->RecoveryArmed = 0;
            service->NextRestartTick = 0;
        }
        SystemLogManager.Log(ready ? SystemLogLevel.Information : SystemLogLevel.Error,
            "svcmgr", ready ? "Service entered the running state." : "Service start failed readiness validation.");
        return ready;
    }

    internal static bool Stop(int index)
    {
        if (index < 0 || index >= s_serviceCount) return false;
        PlatformServiceSnapshot* service = &s_services[index];
        if (service->Critical != 0) return false;
        service->State = PlatformServiceState.Stopping;
        if (service->RuntimeProcessId > 0 &&
            !DefenderUniversalServiceRuntime.Stop(service->RuntimeProcessId))
        {
            service->State = PlatformServiceState.Failed;
            return false;
        }
        service->RuntimeProcessId = 0;
        service->RestartAttemptCount = 0;
        service->RecoveryArmed = 0;
        service->NextRestartTick = 0;
        service->State = PlatformServiceState.Stopped;
        SystemLogManager.Log(SystemLogLevel.Audit, "svcmgr", "Service stopped by administrative request.");
        return true;
    }

    internal static bool Restart(int index)
    {
        if (index < 0 || index >= s_serviceCount) return false;
        if (s_services[index].Critical == 0) Stop(index);
        return Start(index);
    }

    internal static void Poll()
    {
        Ring3DesktopServiceRuntime.Poll();
        ProtectedExecution.PollBackground(out _);
        ProtectedExecution.PollDetached();
        if (s_services == null || Kernel.ClockTicks - s_lastHealthCheck < 500) return;
        s_lastHealthCheck = Kernel.ClockTicks;
        SuperviseRing3DesktopService(Ring3DesktopServiceKind.DisplayServer, "displayd");
        SuperviseRing3DesktopService(Ring3DesktopServiceKind.Compositor, "compositord");
        SuperviseRing3DesktopService(Ring3DesktopServiceKind.Shell, "shelld");
        SuperviseRing3DesktopService(Ring3DesktopServiceKind.SessionBroker, "sessiond");
        SuperviseRing3DesktopService(Ring3DesktopServiceKind.Portal, "portald");
        SuperviseRing3DesktopService(Ring3DesktopServiceKind.NotificationBroker, "notifyd");
        for (int index = 0; index < s_serviceCount; index++)
        {
            PlatformServiceSnapshot* nativeService = &s_services[index];
            if (nativeService->State == PlatformServiceState.Running &&
                DefenderUniversalServiceRuntime.IsManaged(nativeService->Name,
                    PlatformText.Length(nativeService->Name, 24)) &&
                !DefenderUniversalServiceRuntime.IsAlive(nativeService->RuntimeProcessId))
            {
                nativeService->RuntimeProcessId = 0;
                nativeService->State = PlatformServiceState.Failed;
                ScheduleRestart(nativeService);
                SystemLogManager.Log(SystemLogLevel.Error, "svcmgr",
                    "A supervised protocol or compatibility service exited unexpectedly.");
            }
        }
        for (int index = 0; index < s_serviceCount; index++)
        {
            PlatformServiceSnapshot* service = &s_services[index];
            if (service->State != PlatformServiceState.Failed || service->RestartOnFailure == 0 ||
                service->RecoveryArmed == 0 || service->StartMode == PlatformServiceStartMode.Disabled ||
                Kernel.ClockTicks < service->NextRestartTick) continue;
            SystemLogManager.Log(SystemLogLevel.Warning, "svcmgr", "Restart-on-failure policy activated.");
            StartCore(index, true);
        }
    }

    private static void ScheduleRestart(PlatformServiceSnapshot* service)
    {
        if (service == null || service->RestartOnFailure == 0 ||
            service->StartMode == PlatformServiceStartMode.Disabled)
        {
            if (service != null) service->RecoveryArmed = 0;
            return;
        }
        if (service->RestartAttemptCount < MaximumRestartAttempts)
            service->RestartAttemptCount++;
        int shift = service->RestartAttemptCount > 6 ? 6 : service->RestartAttemptCount - 1;
        ulong delay = RestartBaseDelayTicks << shift;
        if (delay > RestartMaximumDelayTicks) delay = RestartMaximumDelayTicks;
        service->RecoveryArmed = 1;
        service->NextRestartTick = Kernel.ClockTicks + delay;
    }

    private static void RegisterRing3DesktopService(PlatformServiceSnapshot* service)
    {
        if (service == null || !Ring3DesktopServiceRuntime.Ready) return;
        int length = PlatformText.Length(service->Name, 24);
        ulong endpoint = 0x44534B5400000000UL | (uint)service->ProcessId;
        if (PlatformText.EqualsLiteral(service->Name, length, "displayd"))
            Ring3DesktopServiceRuntime.Start(Ring3DesktopServiceKind.DisplayServer,
                service->ProcessId, endpoint | 1UL);
        else if (PlatformText.EqualsLiteral(service->Name, length, "compositord"))
            Ring3DesktopServiceRuntime.Start(Ring3DesktopServiceKind.Compositor,
                service->ProcessId, endpoint | 2UL);
        else if (PlatformText.EqualsLiteral(service->Name, length, "shelld"))
            Ring3DesktopServiceRuntime.Start(Ring3DesktopServiceKind.Shell, service->ProcessId, endpoint | 3UL);
        else if (PlatformText.EqualsLiteral(service->Name, length, "sessiond"))
            Ring3DesktopServiceRuntime.Start(Ring3DesktopServiceKind.SessionBroker, service->ProcessId, endpoint | 4UL);
        else if (PlatformText.EqualsLiteral(service->Name, length, "portald"))
            Ring3DesktopServiceRuntime.Start(Ring3DesktopServiceKind.Portal, service->ProcessId, endpoint | 5UL);
        else if (PlatformText.EqualsLiteral(service->Name, length, "notifyd"))
            Ring3DesktopServiceRuntime.Start(Ring3DesktopServiceKind.NotificationBroker, service->ProcessId, endpoint | 6UL);
    }

    private static void SuperviseRing3DesktopService(Ring3DesktopServiceKind kind, string serviceName)
    {
        fixed (char* characters = serviceName)
        {
            int length = serviceName.Length;
            byte* name = stackalloc byte[24];
            for (int index = 0; index < length; index++) name[index] = (byte)characters[index];
            int serviceIndex = Find(name, length);
            if (serviceIndex < 0) return;
            PlatformServiceSnapshot* service = &s_services[serviceIndex];
            Ring3DesktopServiceRecord record;
            if (service->State == PlatformServiceState.Running &&
                Ring3DesktopServiceRuntime.GetRecord(kind, &record) &&
                record.ProcessId == service->ProcessId && record.Generation != 0)
            {
                // A real Ring-3 service heartbeat reaches this same generation-checked
                // path through the service IPC broker. The manager observation keeps
                // the lease alive only while the owning service record is still running.
                Ring3DesktopServiceRuntime.Heartbeat(kind, service->ProcessId, record.Generation);
                return;
            }
            if (Ring3DesktopServiceRuntime.IsLaunchRequired(kind)) Start(serviceIndex);
        }
    }

    internal static bool ReportRing3DesktopHeartbeat(Ring3DesktopServiceKind kind,
        int processId, uint generation, ulong endpoint)
    {
        if (!Ring3DesktopServiceRuntime.ValidateIpcEpoch(kind, generation, endpoint)) return false;
        return Ring3DesktopServiceRuntime.Heartbeat(kind, processId, generation);
    }

    internal static bool SetStartMode(int index, PlatformServiceStartMode mode)
    {
        if (index < 0 || index >= s_serviceCount) return false;
        if (s_services[index].Critical != 0 && mode == PlatformServiceStartMode.Disabled) return false;
        s_services[index].StartMode = mode;
        SaveConfiguration();
        return true;
    }

    internal static int Find(byte* name, int nameLength)
    {
        for (int index = 0; index < s_serviceCount; index++)
            if (PlatformText.Equals(s_services[index].Name,
                PlatformText.Length(s_services[index].Name, 24), name, nameLength)) return index;
        return -1;
    }

    internal static void Print()
    {
        Kernel.ConsoleWriteLine("NAME       PID    STATE      START");
        for (int index = 0; index < s_serviceCount; index++)
        {
            PlatformServiceSnapshot* service = &s_services[index];
            Kernel.ConsoleWriteAscii(service->Name, PlatformText.Length(service->Name, 24));
            Kernel.ConsoleWrite("  "); Kernel.ConsoleWriteUnsigned((ulong)(service->RuntimeProcessId > 0 ?
                service->RuntimeProcessId : service->ProcessId)); Kernel.ConsoleWrite("  ");
            Kernel.ConsoleWrite(ServiceStateText(service->State)); Kernel.ConsoleWrite("  ");
            Kernel.ConsoleWriteLine(service->StartMode == PlatformServiceStartMode.Automatic ? "AUTO" :
                service->StartMode == PlatformServiceStartMode.Manual ? "MANUAL" : "DISABLED");
        }
    }

    internal static string ServiceStateText(PlatformServiceState state)
    {
        return state == PlatformServiceState.Running ? "RUNNING" :
            state == PlatformServiceState.Starting ? "STARTING" :
            state == PlatformServiceState.Stopping ? "STOPPING" :
            state == PlatformServiceState.Failed ? "FAILED" : "STOPPED";
    }

    private static void Add(string nameText, string displayText, bool automatic, bool critical)
    {
        if (s_serviceCount >= MaximumServices) return;
        PlatformServiceSnapshot* service = &s_services[s_serviceCount];
        *service = default;
        service->ProcessId = 1000 + s_serviceCount;
        service->RuntimeProcessId = 0;
        service->StartMode = automatic ? PlatformServiceStartMode.Automatic : PlatformServiceStartMode.Manual;
        service->Critical = critical ? (byte)1 : (byte)0;
        service->RestartOnFailure = 1;
        service->RestartAttemptCount = 0;
        service->RecoveryArmed = 0;
        service->NextRestartTick = 0;
        PlatformText.Copy(service->Name, 24, nameText);
        PlatformText.Copy(service->DisplayName, 48, displayText);
        s_serviceCount++;
    }

    private static void LoadConfiguration()
    {
        if (!StorageStack.IsMounted) return;
        byte* path = stackalloc byte[32];
        int pathLength = PlatformText.Copy(path, 32, "CONFIG/SERVICES.CFG");
        byte* data = stackalloc byte[ConfigurationCapacity];
        int read;
        if (!StorageStack.ReadFile(path, pathLength, data, ConfigurationCapacity, out read))
        {
            SaveConfiguration();
            return;
        }
        int position = 0;
        while (position < read && data[position] != 0)
        {
            int lineStart = position;
            while (position < read && data[position] != (byte)'\n' && data[position] != 0) position++;
            int separator = PlatformText.IndexOf(data + lineStart, position - lineStart, (byte)'=', 0);
            if (separator > 0)
            {
                int index = Find(data + lineStart, separator);
                if (index >= 0)
                {
                    byte value = data[lineStart + separator + 1];
                    if (value == (byte)'0' && s_services[index].Critical == 0)
                        s_services[index].StartMode = PlatformServiceStartMode.Disabled;
                    else if (value == (byte)'1') s_services[index].StartMode = PlatformServiceStartMode.Manual;
                    else if (value == (byte)'2') s_services[index].StartMode = PlatformServiceStartMode.Automatic;
                }
            }
            while (position < read && (data[position] == (byte)'\n' || data[position] == (byte)'\r')) position++;
        }
    }

    private static void SaveConfiguration()
    {
        if (!StorageStack.IsWritable) return;
        byte* path = stackalloc byte[32];
        int pathLength = PlatformText.Copy(path, 32, "CONFIG/SERVICES.CFG");
        byte* data = stackalloc byte[ConfigurationCapacity];
        PlatformText.Zero(data, ConfigurationCapacity);
        int position = 0;
        for (int index = 0; index < s_serviceCount; index++)
        {
            PlatformServiceSnapshot* service = &s_services[index];
            PlatformText.AppendBytes(data, ConfigurationCapacity, ref position, service->Name,
                PlatformText.Length(service->Name, 24));
            PlatformText.AppendByte(data, ConfigurationCapacity, ref position, (byte)'=');
            PlatformText.AppendByte(data, ConfigurationCapacity, ref position,
                (byte)('0' + (byte)service->StartMode));
            PlatformText.AppendByte(data, ConfigurationCapacity, ref position, (byte)'\n');
        }
        StorageStack.CreateFile(path, pathLength, data, ConfigurationCapacity, true);
    }
}

internal static unsafe class InstalledProgramManager
{
    private const int MaximumPrograms = 32;
    private const int RegistryCapacity = 16384;
    private static InstalledProgramSnapshot* s_programs;
    private static byte* s_registryBuffer;
    private static int s_count;

    internal static int Count => s_count;

    internal static bool Initialize()
    {
        s_programs = (InstalledProgramSnapshot*)Kernel.AllocateKernelMemory(
            (nuint)(sizeof(InstalledProgramSnapshot) * MaximumPrograms), 16);
        s_registryBuffer = (byte*)Kernel.AllocateKernelMemory(RegistryCapacity, 16);
        if (s_programs == null || s_registryBuffer == null) return false;
        PlatformText.Zero(s_registryBuffer, RegistryCapacity);
        Refresh();
        return true;
    }

    internal static void Refresh()
    {
        s_count = 0;
        if (s_programs == null) return;
        PlatformText.Zero((byte*)s_programs, (nuint)(sizeof(InstalledProgramSnapshot) * MaximumPrograms));
        if (!StorageStack.IsMounted) return;
        byte* path = stackalloc byte[32];
        int pathLength = PlatformText.Copy(path, 32, "CONFIG/PKGDB.CFG");
        byte* data = s_registryBuffer;
        if (data == null) return;
        PlatformText.Zero(data, RegistryCapacity);
        int read;
        if (!StorageStack.ReadFile(path, pathLength, data, RegistryCapacity, out read)) return;
        int position = 0;
        while (position < read && data[position] != 0)
        {
            int lineStart = position;
            while (position < read && data[position] != (byte)'\n' && data[position] != 0) position++;
            ParseRegistryLine(data + lineStart, position - lineStart);
            while (position < read && (data[position] == (byte)'\n' || data[position] == (byte)'\r')) position++;
        }
        CompactRemoved();
    }

    internal static bool Get(int index, InstalledProgramSnapshot* destination)
    {
        if (destination == null || index < 0 || index >= s_count) return false;
        *destination = s_programs[index];
        return true;
    }

    internal static bool Uninstall(int index)
    {
        if (index < 0 || index >= s_count || s_programs[index].Installed == 0) return false;
        InstalledProgramSnapshot* program = &s_programs[index];
        DefenderPackageResult result = NativePackageManager.Uninstall(program->Id, PlatformText.Length(program->Id, 40));
        Refresh();
        return result == DefenderPackageResult.Success;
    }

    internal static void Print()
    {
        Refresh();
        if (s_count == 0) { Kernel.ConsoleWriteLine("No native packages are installed."); return; }
        for (int index = 0; index < s_count; index++)
        {
            InstalledProgramSnapshot* program = &s_programs[index];
            Kernel.ConsoleWriteAscii(program->Id, PlatformText.Length(program->Id, 40));
            Kernel.ConsoleWrite("  ");
            Kernel.ConsoleWriteAscii(program->Version, PlatformText.Length(program->Version, 24));
            Kernel.ConsoleWriteLine("");
        }
    }

    private static void ParseRegistryLine(byte* line, int length)
    {
        int idStart = PlatformText.FindLiteral(line, length, "ID=");
        int versionStart = PlatformText.FindLiteral(line, length, "VERSION=");
        int pathStart = PlatformText.FindLiteral(line, length, "PATH=");
        int stateStart = PlatformText.FindLiteral(line, length, "STATE=");
        if (idStart < 0 || stateStart < 0) return;
        idStart += 3;
        versionStart = versionStart < 0 ? -1 : versionStart + 8;
        pathStart = pathStart < 0 ? -1 : pathStart + 5;
        stateStart += 6;
        int idLength = PlatformText.FieldLength(line, length, idStart);
        int slot = -1;
        for (int index = 0; index < s_count; index++)
            if (PlatformText.Equals(s_programs[index].Id, PlatformText.Length(s_programs[index].Id, 40), line + idStart, idLength)) { slot = index; break; }
        if (slot < 0)
        {
            if (s_count >= MaximumPrograms) return;
            slot = s_count++;
            s_programs[slot] = default;
            PlatformText.CopyBytes(s_programs[slot].Id, 40, line + idStart, idLength);
        }
        InstalledProgramSnapshot* program = &s_programs[slot];
        program->Installed = PlatformText.StartsWith(line + stateStart, length - stateStart, "INSTALLED") ? (byte)1 : (byte)0;
        if (versionStart >= 0) PlatformText.CopyBytes(program->Version, 24, line + versionStart,
            PlatformText.FieldLength(line, length, versionStart));
        if (pathStart >= 0) PlatformText.CopyBytes(program->Path, 160, line + pathStart,
            PlatformText.FieldLength(line, length, pathStart));
    }

    private static void CompactRemoved()
    {
        int write = 0;
        for (int read = 0; read < s_count; read++)
        {
            if (s_programs[read].Installed == 0) continue;
            if (write != read) s_programs[write] = s_programs[read];
            write++;
        }
        s_count = write;
    }
}

internal static unsafe class BrowserEngine
{
    private const int UrlCapacity = 192;
    private const int ResponseCapacity = 4 * 1024 * 1024;
    private const int TextCapacity = 24576;
    private const int EmbeddedMediaCapacity = 4 * 1024 * 1024;
    private const int MaximumComposedImages = 12;
    private const int ComposedImageCapacity = 4 * 1024 * 1024;
    private const int PlayableMediaCapacity = 8 * 1024 * 1024;
    private const int MaximumRedirects = 5;

    [StructLayout(LayoutKind.Sequential)]
    private struct BrowserImageSlot
    {
        internal byte Used;
        internal byte BottomUp;
        internal ushort BitsPerPixel;
        internal int Length;
        internal int Width;
        internal int Height;
        internal int PixelOffset;
        internal int RowStride;
        internal byte* Data;
    }

    private static byte* s_url;
    private static byte* s_response;
    private static byte* s_text;
    private static byte* s_mediaResponse;
    private static byte* s_playableMedia;
    private static int s_urlLength;
    private static int s_textLength;
    private static int s_status;
    private static int s_lastResponseLength;
    private static BrowserNetworkError s_lastNetworkError;
    private static byte* s_bitmapData;
    private static int s_bitmapLength;
    private static int s_bitmapWidth;
    private static int s_bitmapHeight;
    private static int s_bitmapBitsPerPixel;
    private static int s_bitmapPixelOffset;
    private static int s_bitmapRowStride;
    private static byte s_bitmapBottomUp;
    private static int s_imageResourceCount;
    private static int s_audioResourceCount;
    private static int s_videoResourceCount;
    private static int s_playableMediaLength;
    private static byte s_playableAudio;
    private static byte s_playableVideo;
    private static BrowserImageSlot* s_images;
    private static int s_composedImageCount;
    private static byte s_navigationDownloaded;

    internal static byte* Url => s_url;
    internal static int UrlLength => s_urlLength;
    internal static byte* Text => s_text;
    internal static int TextLength => s_textLength;
    internal static int Status => s_status;
    internal static int LastResponseLength => s_lastResponseLength;
    internal static BrowserNetworkError LastNetworkError => s_lastNetworkError;
    internal static bool CurrentUrlIsHttps => StartsWithAsciiInsensitive(s_url, s_urlLength, "https://");
    internal static bool CurrentUrlIsHttp => StartsWithAsciiInsensitive(s_url, s_urlLength, "http://");
    internal static bool HasBitmap => s_bitmapData != null;
    internal static byte* BitmapData => s_bitmapData;
    internal static int BitmapLength => s_bitmapLength;
    internal static int BitmapWidth => s_bitmapWidth;
    internal static int BitmapHeight => s_bitmapHeight;
    internal static int BitmapBitsPerPixel => s_bitmapBitsPerPixel;
    internal static int BitmapPixelOffset => s_bitmapPixelOffset;
    internal static int BitmapRowStride => s_bitmapRowStride;
    internal static bool BitmapBottomUp => s_bitmapBottomUp != 0;
    internal static int ImageResourceCount => s_imageResourceCount;
    internal static int AudioResourceCount => s_audioResourceCount;
    internal static int VideoResourceCount => s_videoResourceCount;
    internal static int ComposedImageCount => s_composedImageCount;
    internal static bool HasStructuredDocument => BrowserDocumentRuntime.HasDocument;
    internal static int DocumentRunCount => BrowserDocumentRuntime.RunCount;
    internal static bool HasPlayableAudio => s_playableAudio != 0;
    internal static bool HasPlayableVideo => s_playableVideo != 0;
    internal static bool VideoPlaying => DefenderRawVideoPlayback.Playing || DefenderAvPlayback.Playing;
    internal static bool NavigationDownloaded => s_navigationDownloaded != 0;

    internal static bool TryGetComposedImage(int index, out byte* data, out int length,
        out int width, out int height, out int bitsPerPixel, out int pixelOffset,
        out int rowStride, out bool bottomUp)
    {
        data = null; length = width = height = bitsPerPixel = pixelOffset = rowStride = 0; bottomUp = false;
        if (s_images == null || index < 0 || index >= s_composedImageCount || index >= MaximumComposedImages) return false;
        BrowserImageSlot* slot = &s_images[index];
        if (slot->Used == 0 || slot->Data == null) return false;
        data = slot->Data; length = slot->Length; width = slot->Width; height = slot->Height;
        bitsPerPixel = slot->BitsPerPixel; pixelOffset = slot->PixelOffset; rowStride = slot->RowStride;
        bottomUp = slot->BottomUp != 0;
        return true;
    }

    internal static bool Initialize()
    {
        // Keep boot deterministic and memory-bounded. The primary response arena
        // is acquired on first navigation; image and playable-media arenas remain
        // dormant until a matching resource actually requires them.
        s_url = (byte*)Kernel.AllocateKernelMemory(UrlCapacity, 16);
        s_text = (byte*)Kernel.AllocateKernelMemory(TextCapacity, 16);
        s_images = (BrowserImageSlot*)Kernel.AllocateKernelMemory(
            (nuint)(sizeof(BrowserImageSlot) * MaximumComposedImages), 16);
        if (s_url == null || s_text == null || s_images == null) return false;
        s_response = null;
        s_mediaResponse = null;
        s_playableMedia = null;
        PlatformText.Zero(s_url, UrlCapacity);
        PlatformText.Zero(s_text, TextCapacity);
        PlatformText.Zero((byte*)s_images,
            (nuint)(sizeof(BrowserImageSlot) * MaximumComposedImages));
        ClearMediaState();
        if (!BrowserNetworkRuntime.Initialize() || !BrowserDocumentRuntime.Initialize()) return false;
        s_urlLength = PlatformText.Copy(s_url, UrlCapacity, "https://example.com/");
        s_textLength = PlatformText.Copy(s_text, TextCapacity,
            "FUSION BROWSER\n\nTYPE A WEB ADDRESS OR SEARCH TERM IN THE ADDRESS BAR.\nTHE NATIVE STANDARDS FALLBACK RENDERS STATIC AND LEGACY HTML WITH STRUCTURED LAYOUT, LINKS, LISTS, TABLES, FORMS, ENTITIES, AND UTF-8. FULL JAVASCRIPT WEB APPLICATIONS REQUIRE THE SIGNED CHROMIUM CONTENT-SHELL BACKEND.");
        s_status = 0;
        s_lastResponseLength = 0;
        s_lastNetworkError = BrowserNetworkError.None;
        s_navigationDownloaded = 0;
        return true;
    }

    private static bool EnsureResponseBuffer()
    {
        if (s_response != null) return true;
        byte* response = (byte*)Kernel.AllocateKernelMemory(ResponseCapacity, 16);
        if (response == null) return false;
        response[0] = 0;
        s_response = response;
        return true;
    }

    private static bool EnsureMediaResponseBuffer()
    {
        if (s_mediaResponse != null) return true;
        byte* mediaResponse = (byte*)Kernel.AllocateKernelMemory(EmbeddedMediaCapacity, 16);
        if (mediaResponse == null) return false;
        mediaResponse[0] = 0;
        s_mediaResponse = mediaResponse;
        return true;
    }

    private static bool EnsurePlayableMediaBuffer()
    {
        if (s_playableMedia != null) return true;
        byte* playableMedia = (byte*)Kernel.AllocateKernelMemory(PlayableMediaCapacity, 64);
        if (playableMedia == null) return false;
        playableMedia[0] = 0;
        s_playableMedia = playableMedia;
        return true;
    }

    private static bool EnsureImageBuffer(int index)
    {
        if (s_images == null || index < 0 || index >= MaximumComposedImages) return false;
        BrowserImageSlot* slot = &s_images[index];
        if (slot->Data != null) return true;
        byte* data = (byte*)Kernel.AllocateKernelMemory(ComposedImageCapacity, 64);
        if (data == null) return false;
        data[0] = 0;
        slot->Data = data;
        return true;
    }

    internal static bool SetUrl(byte* url, int length)
    {
        if (s_url == null || url == null || length <= 0 || length >= UrlCapacity) return false;
        s_urlLength = PlatformText.CopyBytes(s_url, UrlCapacity, url, length);
        return true;
    }

    internal static bool Navigate(byte* url, int length)
    {
        s_navigationDownloaded = 0;
        byte* normalizedUrl = stackalloc byte[UrlCapacity];
        int normalizedLength;
        if (!NormalizeUrl(url, length, normalizedUrl, UrlCapacity, out normalizedLength) ||
            !SetUrl(normalizedUrl, normalizedLength))
        {
            s_lastNetworkError = BrowserNetworkError.InvalidUrl;
            s_textLength = BrowserNetworkRuntime.WriteErrorPage(s_text, TextCapacity,
                s_lastNetworkError, url, length);
            s_status = 4;
            s_lastResponseLength = 0;
            return false;
        }

        bool remoteWebUrl = StartsWithAsciiInsensitive(s_url, s_urlLength, "https://") ||
            StartsWithAsciiInsensitive(s_url, s_urlLength, "http://");
        if (remoteWebUrl)
        {
            if (!ChromiumContentShellRuntime.PayloadPresent)
            {
                BrowserDocumentRuntime.Reset();
                ClearMediaState();
                s_textLength = PlatformText.Copy(s_text, TextCapacity,
                    "BRW-001: THE SUPERVISED HOST BROWSER BROKER IS NOT CONFIGURED IN THIS INSTALLED IMAGE. REBUILD THE VHDX AND LAUNCH IT THROUGH BUILD-BROWSER.PS1 OR RUN-QEMU.PS1.");
                s_status = 4;
                s_lastResponseLength = 0;
                s_lastNetworkError = BrowserNetworkError.None;
                return false;
            }
            if (ChromiumContentShellRuntime.Navigate(s_url, s_urlLength))
            {
                BrowserDocumentRuntime.Reset();
                ClearMediaState();
                s_textLength = PlatformText.Copy(s_text, TextCapacity,
                    "WEB CONTENT RENDERED BY THE AUTHENTICATED HOST BROWSER BROKER.");
                s_status = 200;
                s_lastResponseLength = 0;
                s_lastNetworkError = BrowserNetworkError.None;
                return true;
            }

            BrowserDocumentRuntime.Reset();
            ClearMediaState();
            s_textLength = PlatformText.Copy(s_text, TextCapacity,
                BrowserBrokerFailureMessage(ChromiumContentShellRuntime.LastBrokerError));
            s_status = 4;
            s_lastResponseLength = 0;
            s_lastNetworkError = BrowserNetworkError.None;
            return false;
        }

        // Native parsing remains available only for local/basic documents.
        s_status = 1;
        if (!EnsureResponseBuffer())
        {
            s_textLength = PlatformText.Copy(s_text, TextCapacity,
                "BROWSER WORKING SET UNAVAILABLE. CLOSE OTHER APPLICATIONS AND RETRY.");
            s_status = 4;
            return false;
        }

        PlatformText.Zero(s_text, TextCapacity);
        BrowserDocumentRuntime.Reset();
        ClearMediaState();
        byte* host = stackalloc byte[128];
        byte* path = stackalloc byte[160];
        byte* location = stackalloc byte[UrlCapacity];
        byte* redirectedUrl = stackalloc byte[UrlCapacity];

        for (int redirectCount = 0; redirectCount <= MaximumRedirects; redirectCount++)
        {
            int hostLength;
            int pathLength;
            bool https;
            if (!ParseUrl(s_url, s_urlLength, host, 128, out hostLength,
                path, 160, out pathLength, out https))
            {
                s_lastNetworkError = BrowserNetworkError.InvalidUrl;
                s_textLength = BrowserNetworkRuntime.WriteErrorPage(s_text, TextCapacity,
                    s_lastNetworkError, s_url, s_urlLength);
                s_status = 4;
                s_lastResponseLength = 0;
                return false;
            }
            int received;
            int statusCode;
            bool fetched = BrowserNetworkRuntime.Fetch(host, hostLength, path, pathLength, https,
                s_response, ResponseCapacity, out received, out statusCode);
            s_lastNetworkError = BrowserNetworkRuntime.LastError;
            s_lastResponseLength = received;
            if (!fetched)
            {
                s_textLength = BrowserNetworkRuntime.WriteErrorPage(s_text, TextCapacity,
                    s_lastNetworkError, host, hostLength);
                s_status = s_lastNetworkError == BrowserNetworkError.TlsProviderUnavailable ? 3 : 4;
                return false;
            }

            if (IsRedirectStatus(statusCode))
            {
                int locationLength = BrowserNetworkRuntime.ReadHeaderValue(s_response, received,
                    "Location", location, UrlCapacity);
                int redirectedLength;
                bool redirectedHttps;
                if (locationLength <= 0 || redirectCount == MaximumRedirects ||
                    !ResolveRedirect(s_url, s_urlLength, host, hostLength, path, pathLength, https,
                        location, locationLength, redirectedUrl, UrlCapacity,
                        out redirectedLength, out redirectedHttps))
                {
                    s_lastNetworkError = BrowserNetworkError.RedirectFailure;
                    s_textLength = BrowserNetworkRuntime.WriteErrorPage(s_text, TextCapacity,
                        s_lastNetworkError, host, hostLength);
                    s_status = 4;
                    return false;
                }
                if (https && !redirectedHttps)
                {
                    s_lastNetworkError = BrowserNetworkError.InsecureRedirectBlocked;
                    s_textLength = BrowserNetworkRuntime.WriteErrorPage(s_text, TextCapacity,
                        s_lastNetworkError, host, hostLength);
                    s_status = 4;
                    return false;
                }
                if (!SetUrl(redirectedUrl, redirectedLength))
                {
                    s_lastNetworkError = BrowserNetworkError.RedirectFailure;
                    s_status = 4;
                    return false;
                }
                continue;
            }

            if (ShouldDownloadResponse(s_response, received))
            {
                byte* savedPath = stackalloc byte[256];
                int savedPathLength;
                ulong savedBytes;
                bool saved = BrowserNetworkRuntime.SaveDownload(s_url, s_urlLength, s_response,
                    received, savedPath, 256, out savedPathLength, out savedBytes);
                BrowserDownloadRuntime.Record(saved ? BrowserDownloadState.Completed : BrowserDownloadState.Failed,
                    s_url, s_urlLength, savedPath, savedPathLength, savedBytes);
                s_navigationDownloaded = saved ? (byte)1 : (byte)0;
                s_textLength = PlatformText.Copy(s_text, TextCapacity, saved
                    ? "DOWNLOAD SAVED TO THE CURRENT USER DOWNLOADS DIRECTORY."
                    : "THE DOWNLOAD COULD NOT BE SAVED.");
                s_status = saved ? 299 : 4;
                return saved;
            }

            int bodyOffset = PlatformText.FindHeaderEnd(s_response, received);
            if (bodyOffset < 0) bodyOffset = 0;
            byte* body = s_response + bodyOffset;
            int bodyLength = received - bodyOffset;
            if (TryLoadImage(body, bodyLength))
            {
                s_textLength = PlatformText.Copy(s_text, TextCapacity,
                    "IMAGE LOADED THROUGH THE SEALED BMP/PNG/JPEG/GIF/WEBP CODEC SERVICE.");
            }
            else if (TryStorePlayableMedia(body, bodyLength))
            {
                s_textLength = PlatformText.Copy(s_text, TextCapacity,
                    s_playableAudio != 0 ?
                    "AUDIO MEDIA LOADED THROUGH THE PCM OR SANDBOXED FFmpeg PIPELINE." :
                    "VIDEO MEDIA LOADED THROUGH THE DFV1 OR SANDBOXED FFmpeg PIPELINE.");
            }
            else
            {
                bool structured = LooksLikeHtml(body, bodyLength) && BrowserDocumentRuntime.Parse(body, bodyLength);
                s_textLength = structured
                    ? PlatformText.Copy(s_text, TextCapacity,
                        "STRUCTURED HTML DOCUMENT LOADED. CSS, IMAGES, LINKS, FORMS, AND MEDIA ARE ACTIVE IN THE NATIVE FALLBACK; MODERN JAVASCRIPT APPLICATIONS USE THE SIGNED CHROMIUM CONTENT-SHELL BACKEND.")
                    : RenderResponse(s_response, received, s_text, TextCapacity);
                if (structured)
                {
                    _ = LoadEmbeddedImages(host, hostLength, path, pathLength, https, body, bodyLength);
                    _ = LoadEmbeddedPlayableMedia(host, hostLength, path, pathLength, https, body, bodyLength);
                }
            }
            s_status = statusCode;
            return true;
        }

        s_lastNetworkError = BrowserNetworkError.RedirectFailure;
        s_textLength = BrowserNetworkRuntime.WriteErrorPage(s_text, TextCapacity,
            s_lastNetworkError, s_url, s_urlLength);
        s_status = 4;
        return false;
    }


    private static string BrowserBrokerFailureMessage(BrowserBrokerError error)
    {
        return error == BrowserBrokerError.ConfigurationMissing
            ? "BRW-001: HOST BROWSER BROKER CONFIGURATION IS MISSING."
            : error == BrowserBrokerError.ConfigurationInvalid
                ? "BRW-002: HOST BROWSER BROKER CONFIGURATION IS INVALID."
                : error == BrowserBrokerError.NetworkUnavailable
                    ? "BRW-003: FUSION OS NETWORKING IS NOT READY."
                    : error == BrowserBrokerError.ConnectionFailed
                        ? "BRW-006: THE QEMU HOST BROWSER BROKER COULD NOT BE REACHED."
                        : error == BrowserBrokerError.AuthenticationFailed
                            ? "BRW-008: HOST BROWSER BROKER AUTHENTICATION FAILED."
                            : error == BrowserBrokerError.ProtocolError
                                ? "BRW-009: HOST BROWSER BROKER PROTOCOL ERROR."
                                : error == BrowserBrokerError.NavigationTimeout
                                    ? "BRW-011: THE PAGE LOAD EXCEEDED THE 45-SECOND DEADLINE."
                                    : error == BrowserBrokerError.FrameDecodeFailed
                                        ? "BRW-015: THE RECEIVED BROWSER FRAME COULD NOT BE DECODED."
                                        : "BRW-014: THE HOST BROWSER ENGINE REPORTED A FAILURE.";
    }

    internal static bool ShowBlankPage()
    {
        if (s_url == null || s_text == null) return false;
        s_urlLength = PlatformText.Copy(s_url, UrlCapacity, "about:blank");
        PlatformText.Zero(s_text, TextCapacity);
        BrowserDocumentRuntime.Reset();
        ClearMediaState();
        s_textLength = PlatformText.Copy(s_text, TextCapacity,
            "FUSION BROWSER\n\nNEW TAB\n\nENTER A WEB ADDRESS OR SEARCH TERM.");
        s_lastResponseLength = 0;
        s_lastNetworkError = BrowserNetworkError.None;
        s_navigationDownloaded = 0;

        // A blank tab is a page transition, not a browser shutdown. Keeping the
        // imported headless process and CDP session alive removes the process
        // teardown/relaunch pause previously seen when creating or closing tabs.
        if (ChromiumContentShellRuntime.PayloadPresent)
        {
            bool rendered = ChromiumContentShellRuntime.Navigate(s_url, s_urlLength);
            s_status = rendered ? 200 : 4;
            return rendered;
        }
        s_status = 0;
        return true;
    }

    internal static bool TryResolveLink(byte* href, int hrefLength, byte* destination,
        int capacity, out int resolvedLength)
    {
        resolvedLength = 0;
        if (href == null || hrefLength <= 0 || hrefLength >= UrlCapacity || destination == null ||
            capacity < UrlCapacity || s_url == null || s_urlLength <= 0) return false;
        if (StartsWithAsciiInsensitive(href, hrefLength, "javascript:") ||
            StartsWithAsciiInsensitive(href, hrefLength, "vbscript:") ||
            StartsWithAsciiInsensitive(href, hrefLength, "data:") ||
            StartsWithAsciiInsensitive(href, hrefLength, "file:") ||
            StartsWithAsciiInsensitive(href, hrefLength, "mailto:")) return false;
        byte* currentHost = stackalloc byte[128];
        byte* currentPath = stackalloc byte[160];
        int currentHostLength;
        int currentPathLength;
        bool currentHttps;
        if (!ParseUrl(s_url, s_urlLength, currentHost, 128, out currentHostLength,
            currentPath, 160, out currentPathLength, out currentHttps)) return false;
        bool resolvedHttps;
        if (!ResolveRedirect(s_url, s_urlLength, currentHost, currentHostLength, currentPath,
            currentPathLength, currentHttps, href, hrefLength, destination, capacity,
            out resolvedLength, out resolvedHttps)) return false;
        if (currentHttps && !resolvedHttps) return false;
        return resolvedLength > 0;
    }

    private static bool ShouldDownloadResponse(byte* response, int length)
    {
        if (response == null || length <= 0) return false;
        byte* value = stackalloc byte[160];
        int dispositionLength = BrowserNetworkRuntime.ReadHeaderValue(response, length,
            "Content-Disposition", value, 160);
        if (dispositionLength > 0 && ContainsAsciiInsensitive(value, dispositionLength, "attachment"))
            return true;
        int typeLength = BrowserNetworkRuntime.ReadHeaderValue(response, length,
            "Content-Type", value, 160);
        if (typeLength <= 0) return false;
        if (StartsWithAsciiInsensitive(value, typeLength, "text/") ||
            StartsWithAsciiInsensitive(value, typeLength, "image/") ||
            StartsWithAsciiInsensitive(value, typeLength, "audio/") ||
            StartsWithAsciiInsensitive(value, typeLength, "video/") ||
            StartsWithAsciiInsensitive(value, typeLength, "application/xhtml") ||
            StartsWithAsciiInsensitive(value, typeLength, "application/json") ||
            StartsWithAsciiInsensitive(value, typeLength, "application/xml")) return false;
        return StartsWithAsciiInsensitive(value, typeLength, "application/octet-stream") ||
            StartsWithAsciiInsensitive(value, typeLength, "application/zip") ||
            StartsWithAsciiInsensitive(value, typeLength, "application/x-") ||
            StartsWithAsciiInsensitive(value, typeLength, "application/pdf") ||
            StartsWithAsciiInsensitive(value, typeLength, "application/vnd.");
    }

    private static bool ContainsAsciiInsensitive(byte* value, int length, string literal)
    {
        if (value == null || literal == null || literal.Length <= 0) return false;
        for (int index = 0; index + literal.Length <= length; index++)
            if (StartsWithAsciiInsensitive(value + index, length - index, literal)) return true;
        return false;
    }

    private static bool LooksLikeHtml(byte* body, int length)
    {
        if (body == null || length <= 0) return false;
        int scan = length < 4096 ? length : 4096;
        for (int index = 0; index < scan; index++)
        {
            if (body[index] != (byte)'<') continue;
            if (StartsWithAsciiInsensitive(body + index, scan - index, "<!doctype") ||
                StartsWithAsciiInsensitive(body + index, scan - index, "<html") ||
                StartsWithAsciiInsensitive(body + index, scan - index, "<head") ||
                StartsWithAsciiInsensitive(body + index, scan - index, "<body") ||
                StartsWithAsciiInsensitive(body + index, scan - index, "<div") ||
                StartsWithAsciiInsensitive(body + index, scan - index, "<p") ||
                StartsWithAsciiInsensitive(body + index, scan - index, "<h1")) return true;
        }
        return false;
    }

    internal static bool DownloadCurrent()
    {
        if (s_url == null || s_urlLength <= 0 || s_response == null || s_lastResponseLength <= 0) return false;
        byte* savedPath = stackalloc byte[256];
        int savedPathLength; ulong savedBytes;
        bool saved = BrowserNetworkRuntime.SaveDownload(s_url, s_urlLength, s_response,
            s_lastResponseLength, savedPath, 256, out savedPathLength, out savedBytes);
        BrowserDownloadRuntime.Record(saved ? BrowserDownloadState.Completed : BrowserDownloadState.Failed,
            s_url, s_urlLength, savedPath, savedPathLength, savedBytes);
        if (!saved) s_lastNetworkError = BrowserNetworkError.StorageFailure;
        return saved;
    }

    internal static bool PlayAudio()
    {
        if (s_playableAudio == 0 || s_playableMedia == null || s_playableMediaLength <= 0) return false;
        if (DefenderAvPlayback.Loaded && DefenderAvPlayback.IsAudio) return DefenderAvPlayback.Play();
        return DefenderPcmPlayback.PlayWav(s_playableMedia, s_playableMediaLength);
    }

    internal static bool PlayVideo()
    {
        if (s_playableVideo == 0) return false;
        return DefenderAvPlayback.Loaded && DefenderAvPlayback.IsVideo
            ? DefenderAvPlayback.Play() : DefenderRawVideoPlayback.Play();
    }

    internal static void PauseVideo()
    {
        if (DefenderAvPlayback.Loaded && DefenderAvPlayback.IsVideo) DefenderAvPlayback.Pause();
        else DefenderRawVideoPlayback.Pause();
    }

    internal static void PumpVideo()
    {
        if (s_playableVideo == 0) return;
        if (DefenderAvPlayback.Loaded && DefenderAvPlayback.IsVideo) DefenderAvPlayback.Pump();
        else DefenderRawVideoPlayback.Pump();
    }

    private static bool NormalizeUrl(byte* input, int length, byte* destination, int capacity,
        out int normalizedLength)
    {
        normalizedLength = 0;
        if (input == null || length <= 0 || destination == null || capacity < 16) return false;
        int start = 0;
        int end = length;
        while (start < end && (input[start] == (byte)' ' || input[start] == (byte)'\t')) start++;
        while (end > start && (input[end - 1] == (byte)' ' || input[end - 1] == (byte)'\t')) end--;
        if (start >= end) return false;

        bool http = StartsWithAsciiInsensitive(input + start, end - start, "http://");
        bool https = StartsWithAsciiInsensitive(input + start, end - start, "https://");
        bool schemeRelative = end - start >= 2 && input[start] == (byte)'/' && input[start + 1] == (byte)'/';
        bool searchQuery = false;
        if (!http && !https && !schemeRelative)
        {
            for (int index = start; index + 2 < end; index++)
                if (input[index] == (byte)':' && input[index + 1] == (byte)'/' && input[index + 2] == (byte)'/')
                    return false;
            for (int index = start; index < end; index++)
                if (input[index] == (byte)' ' || input[index] == (byte)'	') { searchQuery = true; break; }
            if (searchQuery)
            {
                if (!AppendLiteral(destination, capacity, ref normalizedLength,
                    "https://duckduckgo.com/html/?q=")) return false;
                for (int index = start; index < end; index++)
                {
                    byte value = input[index];
                    if (value == (byte)' ' || value == (byte)'	')
                    {
                        if (normalizedLength >= capacity - 1) return false;
                        destination[normalizedLength++] = (byte)'+';
                    }
                    else if ((value >= (byte)'A' && value <= (byte)'Z') ||
                        (value >= (byte)'a' && value <= (byte)'z') ||
                        (value >= (byte)'0' && value <= (byte)'9') ||
                        value == (byte)'-' || value == (byte)'_' || value == (byte)'.' || value == (byte)'~')
                    {
                        if (normalizedLength >= capacity - 1) return false;
                        destination[normalizedLength++] = value;
                    }
                    else
                    {
                        if (value < 0x21 || value > 0x7E || normalizedLength >= capacity - 3) return false;
                        destination[normalizedLength++] = (byte)'%';
                        destination[normalizedLength++] = HexDigit((byte)(value >> 4));
                        destination[normalizedLength++] = HexDigit((byte)(value & 0x0F));
                    }
                }
                destination[normalizedLength] = 0;
                return true;
            }
            if (!AppendLiteral(destination, capacity, ref normalizedLength, "https://")) return false;
        }
        else if (schemeRelative)
        {
            if (!AppendLiteral(destination, capacity, ref normalizedLength, "https:")) return false;
        }

        for (int index = start; index < end; index++)
        {
            byte value = input[index];
            if (value < 0x21 || value > 0x7E || value == (byte)'\\') return false;
            if (normalizedLength >= capacity - 1) return false;
            destination[normalizedLength++] = value;
        }
        destination[normalizedLength] = 0;

        int schemeEnd = StartsWithAsciiInsensitive(destination, normalizedLength, "https://") ? 8 : 7;
        int hostEnd = schemeEnd;
        while (hostEnd < normalizedLength && destination[hostEnd] != (byte)'/' &&
            destination[hostEnd] != (byte)'?' && destination[hostEnd] != (byte)'#') hostEnd++;
        if (hostEnd == schemeEnd) return false;
        if (hostEnd == normalizedLength)
        {
            if (normalizedLength >= capacity - 1) return false;
            destination[normalizedLength++] = (byte)'/';
            destination[normalizedLength] = 0;
        }
        else if (destination[hostEnd] == (byte)'?' || destination[hostEnd] == (byte)'#')
        {
            if (normalizedLength >= capacity - 1) return false;
            for (int index = normalizedLength; index > hostEnd; index--)
                destination[index] = destination[index - 1];
            destination[hostEnd] = (byte)'/';
            normalizedLength++;
            destination[normalizedLength] = 0;
        }
        return true;
    }

    private static bool ParseUrl(byte* url, int length, byte* host, int hostCapacity,
        out int hostLength, byte* path, int pathCapacity, out int pathLength, out bool https)
    {
        hostLength = pathLength = 0;
        https = false;
        int position;
        if (StartsWithAsciiInsensitive(url, length, "http://")) position = 7;
        else if (StartsWithAsciiInsensitive(url, length, "https://")) { position = 8; https = true; }
        else return false;
        while (position < length && url[position] != (byte)'/' && url[position] != (byte)'?' &&
            url[position] != (byte)'#' && hostLength < hostCapacity - 1)
            host[hostLength++] = url[position++];
        if (hostLength == 0 || position < length && hostLength >= hostCapacity - 1) return false;
        host[hostLength] = 0;
        if (position >= length || url[position] == (byte)'#') path[pathLength++] = (byte)'/';
        else
        {
            if (url[position] == (byte)'?') path[pathLength++] = (byte)'/';
            while (position < length && url[position] != (byte)'#' && pathLength < pathCapacity - 1)
                path[pathLength++] = url[position++];
            if (position < length && url[position] != (byte)'#') return false;
        }
        path[pathLength] = 0;
        return true;
    }

    private static bool ResolveRedirect(byte* currentUrl, int currentUrlLength,
        byte* host, int hostLength, byte* path, int pathLength, bool currentHttps,
        byte* location, int locationLength, byte* destination, int capacity,
        out int destinationLength, out bool destinationHttps)
    {
        destinationLength = 0;
        destinationHttps = false;
        if (location == null || locationLength <= 0) return false;
        int start = 0;
        int end = locationLength;
        while (start < end && (location[start] == (byte)' ' || location[start] == (byte)'\t')) start++;
        while (end > start && (location[end - 1] == (byte)' ' || location[end - 1] == (byte)'\t')) end--;
        if (start >= end) return false;

        if (StartsWithAsciiInsensitive(location + start, end - start, "http://") ||
            StartsWithAsciiInsensitive(location + start, end - start, "https://") ||
            (end - start >= 2 && location[start] == (byte)'/' && location[start + 1] == (byte)'/'))
        {
            if (!NormalizeUrl(location + start, end - start, destination, capacity, out destinationLength)) return false;
            destinationHttps = StartsWithAsciiInsensitive(destination, destinationLength, "https://");
            return true;
        }

        if (!AppendLiteral(destination, capacity, ref destinationLength,
            currentHttps ? "https://" : "http://")) return false;
        if (!AppendBytes(destination, capacity, ref destinationLength, host, hostLength)) return false;
        if (location[start] == (byte)'/')
        {
            if (!AppendBytes(destination, capacity, ref destinationLength,
                location + start, end - start)) return false;
        }
        else if (location[start] == (byte)'?')
        {
            int baseLength = 0;
            while (baseLength < pathLength && path[baseLength] != (byte)'?' && path[baseLength] != (byte)'#')
                baseLength++;
            if (baseLength == 0 && !AppendLiteral(destination, capacity, ref destinationLength, "/")) return false;
            if (baseLength > 0 && !AppendBytes(destination, capacity, ref destinationLength, path, baseLength)) return false;
            if (!AppendBytes(destination, capacity, ref destinationLength,
                location + start, end - start)) return false;
        }
        else
        {
            int directoryLength = pathLength;
            while (directoryLength > 0 && path[directoryLength - 1] != (byte)'/') directoryLength--;
            if (directoryLength <= 0)
            {
                if (!AppendLiteral(destination, capacity, ref destinationLength, "/")) return false;
            }
            else if (!AppendBytes(destination, capacity, ref destinationLength, path, directoryLength)) return false;
            if (!AppendBytes(destination, capacity, ref destinationLength,
                location + start, end - start)) return false;
        }
        destination[destinationLength] = 0;
        destinationHttps = currentHttps;
        return true;
    }

    private static bool IsRedirectStatus(int statusCode) =>
        statusCode == 301 || statusCode == 302 || statusCode == 303 ||
        statusCode == 307 || statusCode == 308;

    private static bool StartsWithAsciiInsensitive(byte* value, int length, string literal)
    {
        if (value == null || literal == null || length < literal.Length) return false;
        fixed (char* characters = literal)
        {
            for (int index = 0; index < literal.Length; index++)
            {
                byte left = value[index];
                byte right = (byte)characters[index];
                if (left >= (byte)'A' && left <= (byte)'Z') left = (byte)(left + 32);
                if (right >= (byte)'A' && right <= (byte)'Z') right = (byte)(right + 32);
                if (left != right) return false;
            }
        }
        return true;
    }

    private static byte HexDigit(byte value) =>
        value < 10 ? (byte)((byte)'0' + value) : (byte)((byte)'A' + value - 10);

    private static bool AppendLiteral(byte* destination, int capacity, ref int position, string value)
    {
        fixed (char* characters = value)
        {
            for (int index = 0; index < value.Length; index++)
            {
                if (position >= capacity - 1) return false;
                destination[position++] = (byte)characters[index];
            }
        }
        destination[position] = 0;
        return true;
    }

    private static bool AppendBytes(byte* destination, int capacity, ref int position,
        byte* source, int length)
    {
        if (source == null || length < 0) return false;
        for (int index = 0; index < length; index++)
        {
            if (position >= capacity - 1) return false;
            destination[position++] = source[index];
        }
        destination[position] = 0;
        return true;
    }

    private static int LoadEmbeddedImages(byte* pageHost, int pageHostLength,
        byte* pagePath, int pagePathLength, bool pageHttps, byte* html, int htmlLength)
    {
        if (pageHost == null || pageHostLength <= 0 || html == null || htmlLength <= 0) return 0;
        int loaded = 0;
        int resourceIndex = 0;
        for (int index = 0; index < htmlLength && resourceIndex < MaximumComposedImages; index++)
        {
            if (index + 4 >= htmlLength || !StartsWithAsciiInsensitive(html + index,
                htmlLength - index, "<img")) continue;
            int tagEnd = index + 4;
            while (tagEnd < htmlLength && html[tagEnd] != (byte)'>' && tagEnd - index < 1024) tagEnd++;
            if (tagEnd >= htmlLength) break;
            int sourceLength;
            int relative = FindAttribute(html + index + 4, tagEnd - index - 4, "src", out sourceLength);
            if (relative >= 0 && sourceLength > 0 && sourceLength < 240 &&
                TryFetchAndStoreImage(pageHost, pageHostLength, pagePath, pagePathLength, pageHttps,
                    html + index + 4 + relative, sourceLength, resourceIndex)) loaded++;
            resourceIndex++;
            index = tagEnd;
        }
        return loaded;
    }

    private static bool TryFetchAndStoreImage(byte* pageHost, int pageHostLength,
        byte* pagePath, int pagePathLength, bool pageHttps, byte* sourceValue, int sourceLength,
        int resourceIndex)
    {
        byte* host = stackalloc byte[128];
        byte* path = stackalloc byte[256];
        int hostLength;
        int pathLength;
        bool https;
        if (PlatformText.StartsWith(sourceValue, sourceLength, "http://") ||
            PlatformText.StartsWith(sourceValue, sourceLength, "https://"))
        {
            if (!ParseUrl(sourceValue, sourceLength, host, 128, out hostLength,
                path, 256, out pathLength, out https)) return false;
            if (!AsciiEquals(host, hostLength, pageHost, pageHostLength)) return false;
            if (https && !ChromiumTlsBroker.ProviderReady) return false;
        }
        else
        {
            hostLength = PlatformText.CopyBytes(host, 128, pageHost, pageHostLength);
            if (sourceValue[0] == (byte)'/')
                pathLength = PlatformText.CopyBytes(path, 256, sourceValue, sourceLength);
            else
            {
                int directoryLength = 1;
                for (int n = 0; n < pagePathLength; n++)
                    if (pagePath[n] == (byte)'/') directoryLength = n + 1;
                if (directoryLength + sourceLength >= 256) return false;
                pathLength = PlatformText.CopyBytes(path, 256, pagePath, directoryLength);
                for (int n = 0; n < sourceLength; n++) path[pathLength++] = sourceValue[n];
                path[pathLength] = 0;
            }
            https = pageHttps;
            if (https && !ChromiumTlsBroker.ProviderReady) return false;
        }
        if (ContainsParentTraversal(path, pathLength) || !EnsureMediaResponseBuffer()) return false;
        int received;
        int statusCode;
        bool fetched = https
            ? MediaHttpsFetch.TryGet(host, hostLength, path, pathLength, s_mediaResponse,
                EmbeddedMediaCapacity, out received, out statusCode)
            : NetworkStack.HttpGetToBuffer(host, hostLength, path, pathLength,
                s_mediaResponse, EmbeddedMediaCapacity, out received, out statusCode);
        if (!fetched || statusCode < 200 || statusCode >= 300) return false;
        int bodyOffset = PlatformText.FindHeaderEnd(s_mediaResponse, received);
        if (bodyOffset < 0) bodyOffset = 0;
        return TryLoadImageAt(s_mediaResponse + bodyOffset, received - bodyOffset, resourceIndex);
    }

    private static int LoadEmbeddedPlayableMedia(byte* pageHost, int pageHostLength,
        byte* pagePath, int pagePathLength, bool pageHttps, byte* html, int htmlLength)
    {
        if (pageHost == null || html == null || htmlLength <= 0) return 0;
        for (int index = 0; index < htmlLength; index++)
        {
            bool audio = PlatformText.StartsWith(html + index, htmlLength - index, "<audio");
            bool video = PlatformText.StartsWith(html + index, htmlLength - index, "<video");
            if (!audio && !video) continue;
            int tagEnd = index + (audio ? 6 : 6);
            while (tagEnd < htmlLength && html[tagEnd] != (byte)'>' && tagEnd - index < 1024) tagEnd++;
            if (tagEnd >= htmlLength) return 0;
            int sourceLength;
            int sourceOffset = FindAttribute(html + index + 6, tagEnd - index - 6, "src", out sourceLength);
            if (sourceOffset < 0 || sourceLength <= 0 || sourceLength >= 240) { index = tagEnd; continue; }
            if (TryFetchPlayableMedia(pageHost, pageHostLength, pagePath, pagePathLength, pageHttps,
                html + index + 6 + sourceOffset, sourceLength)) return 1;
            index = tagEnd;
        }
        return 0;
    }

    private static bool TryFetchPlayableMedia(byte* pageHost, int pageHostLength,
        byte* pagePath, int pagePathLength, bool pageHttps, byte* sourceValue, int sourceLength)
    {
        byte* host = stackalloc byte[128];
        byte* path = stackalloc byte[256];
        int hostLength; int pathLength; bool https;
        if (PlatformText.StartsWith(sourceValue, sourceLength, "http://") ||
            PlatformText.StartsWith(sourceValue, sourceLength, "https://"))
        {
            if (!ParseUrl(sourceValue, sourceLength, host, 128, out hostLength, path, 256, out pathLength, out https)) return false;
            if (!AsciiEquals(host, hostLength, pageHost, pageHostLength)) return false;
        }
        else
        {
            hostLength = PlatformText.CopyBytes(host, 128, pageHost, pageHostLength);
            if (sourceValue[0] == (byte)'/') pathLength = PlatformText.CopyBytes(path, 256, sourceValue, sourceLength);
            else
            {
                int directoryLength = 1;
                for (int n = 0; n < pagePathLength; n++) if (pagePath[n] == (byte)'/') directoryLength = n + 1;
                if (directoryLength + sourceLength >= 256) return false;
                pathLength = PlatformText.CopyBytes(path, 256, pagePath, directoryLength);
                for (int n = 0; n < sourceLength; n++) path[pathLength++] = sourceValue[n];
                path[pathLength] = 0;
            }
            https = pageHttps;
        }
        if (ContainsParentTraversal(path, pathLength) || (https && !ChromiumTlsBroker.ProviderReady) ||
            !EnsureMediaResponseBuffer()) return false;
        int received; int statusCode;
        if (https) return TryFetchHttpsPlayableMedia(host, hostLength, path, pathLength);
        bool fetched = NetworkStack.HttpGetToBuffer(host, hostLength, path, pathLength,
            s_mediaResponse, EmbeddedMediaCapacity, out received, out statusCode);
        if (!fetched || statusCode < 200 || statusCode >= 300) return false;
        int bodyOffset = PlatformText.FindHeaderEnd(s_mediaResponse, received);
        if (bodyOffset < 0) bodyOffset = 0;
        return TryStorePlayableMedia(s_mediaResponse + bodyOffset, received - bodyOffset);
    }

    private static bool TryFetchHttpsPlayableMedia(byte* host, int hostLength, byte* path, int pathLength)
    {
        if (!EnsureMediaResponseBuffer() || !EnsurePlayableMediaBuffer()) return false;
        const int HeaderReserve = 8192;
        int maximumChunk = EmbeddedMediaCapacity - HeaderReserve;
        if (maximumChunk <= 0) return false;
        ulong offset = 0;
        ulong entityLength = 0;
        int total = 0;
        while (total < PlayableMediaCapacity)
        {
            ulong remaining = (ulong)(PlayableMediaCapacity - total);
            ulong amount = remaining < (ulong)maximumChunk ? remaining : (ulong)maximumChunk;
            int received; int statusCode; ulong reportedLength;
            if (!MediaHttpsFetch.TryGetRange(host, hostLength, path, pathLength, offset,
                offset + amount - 1UL, s_mediaResponse, EmbeddedMediaCapacity, out received,
                out statusCode, out reportedLength)) return false;
            if (statusCode != 206 && !(offset == 0 && statusCode >= 200 && statusCode < 300)) return false;
            int bodyOffset = PlatformText.FindHeaderEnd(s_mediaResponse, received);
            if (bodyOffset < 0 || bodyOffset > received) return false;
            int bodyLength = received - bodyOffset;
            if (bodyLength <= 0 || bodyLength > PlayableMediaCapacity - total) return false;
            for (int index = 0; index < bodyLength; index++)
                s_playableMedia[total + index] = s_mediaResponse[bodyOffset + index];
            total += bodyLength;
            offset += (ulong)bodyLength;
            if (reportedLength != 0) entityLength = reportedLength;
            if (statusCode != 206 || (entityLength != 0 && offset >= entityLength) || bodyLength < (int)amount) break;
        }
        if (entityLength != 0 && (ulong)total != entityLength) return false;
        return TryStorePlayableMedia(s_playableMedia, total);
    }

    private static bool TryStorePlayableMedia(byte* data, int length)
    {
        if (data == null || length <= 0 || length > PlayableMediaCapacity) return false;
        bool wav = length >= 12 && data[0] == (byte)'R' && data[1] == (byte)'I' &&
            data[2] == (byte)'F' && data[3] == (byte)'F' && data[8] == (byte)'W' &&
            data[9] == (byte)'A' && data[10] == (byte)'V' && data[11] == (byte)'E';
        bool rawVideo = length >= 24 && data[0] == (byte)'D' && data[1] == (byte)'F' &&
            data[2] == (byte)'V' && data[3] == (byte)'1';
        bool standardAv = !wav && !rawVideo && DefenderAvPlayback.Load(data, length);
        if (!wav && !rawVideo && !standardAv) return false;
        if (!EnsurePlayableMediaBuffer()) return false;
        if (data != s_playableMedia)
        {
            for (int index = 0; index < length; index++) s_playableMedia[index] = data[index];
        }
        s_playableMediaLength = length;
        s_playableAudio = (wav || (standardAv && DefenderAvPlayback.IsAudio)) ? (byte)1 : (byte)0;
        s_playableVideo = rawVideo && DefenderRawVideoPlayback.Load(s_playableMedia, length) ? (byte)1 :
            standardAv && DefenderAvPlayback.IsVideo ? (byte)1 : (byte)0;
        return s_playableAudio != 0 || s_playableVideo != 0;
    }

    private static int FindAttribute(byte* attributes, int length, string name, out int valueLength)
    {
        valueLength = 0;
        if (attributes == null || length <= 0 || name == null) return -1;
        int nameLength = name.Length;
        for (int index = 0; index + nameLength < length; index++)
        {
            bool matches = true;
            for (int n = 0; n < nameLength; n++)
            {
                byte value = attributes[index + n];
                if (value >= (byte)'A' && value <= (byte)'Z') value = (byte)(value + 32);
                if (value != (byte)name[n]) { matches = false; break; }
            }
            if (!matches) continue;
            int position = index + nameLength;
            while (position < length && (attributes[position] == (byte)' ' || attributes[position] == (byte)'\t')) position++;
            if (position >= length || attributes[position++] != (byte)'=') continue;
            while (position < length && (attributes[position] == (byte)' ' || attributes[position] == (byte)'\t')) position++;
            if (position >= length) return -1;
            byte quote = 0;
            if (attributes[position] == (byte)'"' || attributes[position] == (byte)'\'') quote = attributes[position++];
            int start = position;
            while (position < length)
            {
                byte value = attributes[position];
                if ((quote != 0 && value == quote) ||
                    (quote == 0 && (value == (byte)' ' || value == (byte)'\t' || value == (byte)'>'))) break;
                position++;
            }
            valueLength = position - start;
            return start;
        }
        return -1;
    }

    private static bool AsciiEquals(byte* left, int leftLength, byte* right, int rightLength)
    {
        if (left == null || right == null || leftLength != rightLength) return false;
        for (int i = 0; i < leftLength; i++)
        {
            byte a = left[i]; byte b = right[i];
            if (a >= (byte)'A' && a <= (byte)'Z') a = (byte)(a + 32);
            if (b >= (byte)'A' && b <= (byte)'Z') b = (byte)(b + 32);
            if (a != b) return false;
        }
        return true;
    }

    private static bool ContainsParentTraversal(byte* path, int length)
    {
        if (path == null || length <= 0) return true;
        for (int i = 0; i + 1 < length; i++)
            if (path[i] == (byte)'.' && path[i + 1] == (byte)'.' &&
                (i == 0 || path[i - 1] == (byte)'/') &&
                (i + 2 == length || path[i + 2] == (byte)'/')) return true;
        return false;
    }

    private static int RenderResponse(byte* response, int length, byte* destination, int capacity)
    {
        int body = PlatformText.FindHeaderEnd(response, length);
        if (body < 0) body = 0;
        int output = 0;
        bool inTag = false;
        bool pendingSpace = false;
        for (int index = body; index < length && output < capacity - 1; index++)
        {
            byte value = response[index];
            if (value == (byte)'<')
            {
                inTag = true;
                if (PlatformText.StartsWith(response + index, length - index, "<img"))
                {
                    s_imageResourceCount++;
                    output = AppendMediaPlaceholder(destination, output, capacity,
                        "\n[IMAGE RESOURCE: SEALED PNG/JPEG/GIF/WEBP DECODER ACTIVE]\n");
                }
                else if (PlatformText.StartsWith(response + index, length - index, "<audio"))
                {
                    s_audioResourceCount++;
                    output = AppendMediaPlaceholder(destination, output, capacity,
                        "\n[AUDIO RESOURCE: WAV PCM PLAYBACK ACTIVE; COMPRESSED AUDIO USES A SEALED PROVIDER]\n");
                }
                else if (PlatformText.StartsWith(response + index, length - index, "<video"))
                {
                    s_videoResourceCount++;
                    output = AppendMediaPlaceholder(destination, output, capacity,
                        "\n[VIDEO RESOURCE: SOFTWARE PRESENTER ACTIVE; COMPRESSED VIDEO USES A SEALED PROVIDER]\n");
                }
                else if (PlatformText.StartsWith(response + index, length - index, "<br") ||
                    PlatformText.StartsWith(response + index, length - index, "</p") ||
                    PlatformText.StartsWith(response + index, length - index, "</h") ||
                    PlatformText.StartsWith(response + index, length - index, "</li"))
                    destination[output++] = (byte)'\n';
                continue;
            }
            if (value == (byte)'>') { inTag = false; pendingSpace = true; continue; }
            if (inTag) continue;
            if (value == (byte)'\r') continue;
            if (value == (byte)'\n' || value == (byte)'\t' || value == (byte)' ')
            {
                pendingSpace = true;
                continue;
            }
            if (pendingSpace && output > 0 && destination[output - 1] != (byte)'\n') destination[output++] = (byte)' ';
            pendingSpace = false;
            destination[output++] = value >= 0x20 && value <= 0x7E ? value : (byte)'?';
        }
        destination[output] = 0;
        return output;
    }

    private static int AppendMediaPlaceholder(byte* destination, int output, int capacity, string value)
    {
        fixed (char* characters = value)
        {
            int length = value.Length;
            for (int index = 0; index < length && output < capacity - 1; index++)
                destination[output++] = (byte)characters[index];
        }
        return output;
    }

    private static void ClearMediaState()
    {
        s_bitmapData = null;
        s_bitmapLength = 0;
        s_bitmapWidth = 0;
        s_bitmapHeight = 0;
        s_bitmapBitsPerPixel = 0;
        s_bitmapPixelOffset = 0;
        s_bitmapRowStride = 0;
        s_bitmapBottomUp = 0;
        s_imageResourceCount = 0;
        s_audioResourceCount = 0;
        s_videoResourceCount = 0;
        s_playableMediaLength = 0;
        s_playableAudio = 0;
        s_playableVideo = 0;
        DefenderRawVideoPlayback.Unload();
        DefenderAvPlayback.Unload();
        s_composedImageCount = 0;
        if (s_images != null)
        {
            for (int index = 0; index < MaximumComposedImages; index++)
            {
                s_images[index].Used = 0;
                s_images[index].Length = 0;
            }
        }
    }

    private static bool TryLoadImage(byte* data, int length)
    {
        return TryLoadImageAt(data, length, s_composedImageCount);
    }

    private static bool TryLoadImageAt(byte* data, int length, int resourceIndex)
    {
        if (data == null || length <= 0 || s_images == null || resourceIndex < 0 ||
            resourceIndex >= MaximumComposedImages) return false;
        if (length < 54 || data[0] != (byte)'B' || data[1] != (byte)'M')
        {
            if (!EnsureImageBuffer(resourceIndex)) return false;
            BrowserImageSlot* decodedSlot = &s_images[resourceIndex];
            if (!ChromiumMediaCodecRuntime.TryDecodeImage(
                data, length, decodedSlot->Data, ComposedImageCapacity, out int decodedWidth,
                out int decodedHeight, out int decodedStride, out _, out bool decodedAlpha)) return false;
            ulong decodedLength = (ulong)(uint)decodedStride * (ulong)(uint)decodedHeight;
            if (decodedLength == 0 || decodedLength > ComposedImageCapacity) return false;
            decodedSlot->Used = 1;
            decodedSlot->Length = (int)decodedLength;
            decodedSlot->Width = decodedWidth;
            decodedSlot->Height = decodedHeight;
            decodedSlot->BitsPerPixel = 32;
            decodedSlot->PixelOffset = 0;
            decodedSlot->RowStride = decodedStride;
            decodedSlot->BottomUp = 0;
            if (resourceIndex >= s_composedImageCount) s_composedImageCount = resourceIndex + 1;
            if (s_bitmapData == null || resourceIndex == 0)
            {
                s_bitmapData = decodedSlot->Data;
                s_bitmapLength = decodedSlot->Length;
                s_bitmapWidth = decodedSlot->Width;
                s_bitmapHeight = decodedSlot->Height;
                s_bitmapBitsPerPixel = decodedSlot->BitsPerPixel;
                s_bitmapPixelOffset = decodedSlot->PixelOffset;
                s_bitmapRowStride = decodedSlot->RowStride;
                s_bitmapBottomUp = decodedSlot->BottomUp;
            }
            s_imageResourceCount = s_composedImageCount;
            _ = decodedAlpha;
            return true;
        }
        int pixelOffset = (int)Read32(data + 10);
        uint dibSize = Read32(data + 14);
        int width = (int)Read32(data + 18);
        int rawHeight = (int)Read32(data + 22);
        ushort planes = Read16(data + 26);
        ushort bits = Read16(data + 28);
        uint compression = Read32(data + 30);
        if (dibSize < 40 || width <= 0 || rawHeight == 0 || planes != 1 ||
            (bits != 24 && bits != 32) || compression != 0 || pixelOffset < 54 || pixelOffset >= length)
            return false;
        int height = rawHeight < 0 ? -rawHeight : rawHeight;
        if (width > 4096 || height > 4096) return false;
        int rowStride = ((width * bits + 31) / 32) * 4;
        ulong required = (ulong)pixelOffset + (ulong)rowStride * (ulong)height;
        if (required > (ulong)length) return false;
        if (s_images == null || resourceIndex >= MaximumComposedImages || length > ComposedImageCapacity) return false;
        if (!EnsureImageBuffer(resourceIndex)) return false;
        BrowserImageSlot* slot = &s_images[resourceIndex];
        for (int index = 0; index < length; index++) slot->Data[index] = data[index];
        slot->Used = 1;
        slot->Length = length;
        slot->Width = width;
        slot->Height = height;
        slot->BitsPerPixel = bits;
        slot->PixelOffset = pixelOffset;
        slot->RowStride = rowStride;
        slot->BottomUp = rawHeight > 0 ? (byte)1 : (byte)0;
        if (resourceIndex >= s_composedImageCount) s_composedImageCount = resourceIndex + 1;
        if (s_bitmapData == null || resourceIndex == 0)
        {
            s_bitmapData = slot->Data;
            s_bitmapLength = slot->Length;
            s_bitmapWidth = slot->Width;
            s_bitmapHeight = slot->Height;
            s_bitmapBitsPerPixel = slot->BitsPerPixel;
            s_bitmapPixelOffset = slot->PixelOffset;
            s_bitmapRowStride = slot->RowStride;
            s_bitmapBottomUp = slot->BottomUp;
        }
        s_imageResourceCount = s_composedImageCount;
        return true;
    }

    private static ushort Read16(byte* data) => (ushort)(data[0] | data[1] << 8);
    private static uint Read32(byte* data) =>
        (uint)(data[0] | data[1] << 8 | data[2] << 16 | data[3] << 24);
}

internal static unsafe class MediaHttpsFetch
{
    internal static bool TryGet(byte* host, int hostLength, byte* path, int pathLength,
        byte* destination, int capacity, out int received, out int statusCode)
    {
        received = 0;
        statusCode = 0;
        if (!ChromiumTlsBroker.ProviderReady || host == null || hostLength <= 0 || path == null ||
            pathLength <= 0 || destination == null || capacity <= 0) return false;
        return ChromiumTlsRuntime.TryGet(host, hostLength, path, pathLength, destination, capacity,
            out received, out statusCode);
    }

    internal static bool TryGetRange(byte* host, int hostLength, byte* path, int pathLength,
        ulong rangeStart, ulong rangeEnd, byte* destination, int capacity, out int received,
        out int statusCode, out ulong entityLength)
    {
        received = 0;
        statusCode = 0;
        entityLength = 0;
        if (!ChromiumTlsBroker.ProviderReady || host == null || hostLength <= 0 || path == null ||
            pathLength <= 0 || destination == null || capacity <= 0) return false;
        return ChromiumTlsRuntime.TryGetRange(host, hostLength, path, pathLength, rangeStart, rangeEnd,
            destination, capacity, out received, out statusCode, out entityLength);
    }
}

internal static unsafe class SecureUpdateManager
{
    private static bool s_initialized;
    private static bool s_tlsAvailable;
    private static bool s_asymmetricVerifierAvailable;

    internal static bool Initialized => s_initialized;
    internal static bool TlsAvailable => s_tlsAvailable;
    internal static bool AsymmetricVerifierAvailable => s_asymmetricVerifierAvailable;

    internal static void Initialize()
    {
        s_initialized = true;
        // HMAC DPK2 remains operational. Public repository updates are disabled
        // until the Ring-3 TLS/X.509 service and public-key DPK3 verifier land.
        s_tlsAvailable = false;
        s_asymmetricVerifierAvailable = false;
    }


    internal static void PrintStatus()
    {
        Kernel.ConsoleWriteLine("Secure update service: staged, network downloads disabled by policy");
        Kernel.ConsoleWriteLine("DPK2 private-deployment HMAC verification: operational");
        Kernel.ConsoleWriteLine("DPK3 public-key verification: pending Ed25519 verifier and trust-store migration");
        Kernel.ConsoleWriteLine("HTTPS repository transport: pending Ring-3 TLS 1.3/X.509 service");
    }
}

internal static unsafe class PlatformRuntime
{
    private static bool s_initialized;

    internal static bool Initialize()
    {
        Kernel.ReportBootProgress(74, DefenderBootProgressStage.HardwareAbstraction);
        HardwareAbstractionLayer.Initialize();
        if (!SystemLogManager.Initialize()) return InitializationFailed("structured event log");
        Kernel.ReportBootProgress(75, DefenderBootProgressStage.UsbAudio);
        UsbManager.Initialize();
        SoundManager.Initialize();
        DefenderAudioOutputRuntime.Initialize();
        Kernel.ReportBootProgress(76, DefenderBootProgressStage.IpcRegistry);
        if (!IpcManager.Initialize()) return InitializationFailed("IPC manager");
        if (!SystemRegistry.Initialize()) return InitializationFailed("system registry");
        if (!InstalledProgramManager.Initialize()) return InitializationFailed("installed-program registry");
        Kernel.ReportBootProgress(77, DefenderBootProgressStage.MediaTls);
        ChromiumMediaCodecRuntime.Initialize();
        ChromiumAvCodecRuntime.Initialize();
        ChromiumTlsRuntime.Initialize();
        ChromiumMediaPipelineRuntime.Initialize();
        Kernel.ReportBootProgress(78, DefenderBootProgressStage.BrowserHost);
        if (!BrowserEngine.Initialize()) return InitializationFailed("browser engine");
        if (!Kernel.DefenderBrowserRuntime.Initialize()) return InitializationFailed("browser host runtime");
        SecureUpdateManager.Initialize();
        Kernel.ReportBootProgress(79, DefenderBootProgressStage.ServiceManager);
        if (!ServiceManager.Initialize()) return InitializationFailed("service manager");
        s_initialized = true;
        SystemLogManager.Log(SystemLogLevel.Information, "svcmgr", "v0.62.0 platform services initialized.");
        Kernel.ConsoleWriteLine("[SVC] v0.62.0 services initialized with driverd, volumed, filesystems and Fusion management apps.");
        return true;
    }

    private static bool InitializationFailed(string component)
    {
        Kernel.ConsoleWrite("[SVC] Initialization failed: ");
        Kernel.ConsoleWriteLine(component);
        return false;
    }

    internal static void Poll()
    {
        if (!s_initialized) return;
        // Service health checks are deliberately bounded and nonblocking.
        NetworkStack.Poll();
        ServiceManager.Poll();
    }

    internal static bool TryExecuteCommand(byte* line, int length, int commandLength, int argument)
    {
        if (PlatformText.EqualsLiteral(line, commandLength, "service"))
        {
            int serviceArgumentLength = argument < length ? length - argument : 0;
            int serviceOperationLength = serviceArgumentLength > 0 ? PlatformText.TokenLength(line + argument, serviceArgumentLength, 0) : 0;
            bool readOnly = serviceOperationLength == 0 ||
                PlatformText.EqualsLiteral(line + argument, serviceOperationLength, "list") ||
                PlatformText.EqualsLiteral(line + argument, serviceOperationLength, "status");
            if (!readOnly && !IsAdministrator())
            {
                Kernel.ConsoleWriteLine("Administrator privileges are required for service control.");
                return true;
            }
            ExecuteService(line + argument, serviceArgumentLength);
            return true;
        }
        if (PlatformText.EqualsLiteral(line, commandLength, "tasklist"))
        {
            ProcessManagement.PrintAll();
            return true;
        }
        if (PlatformText.EqualsLiteral(line, commandLength, "taskkill"))
        {
            if (!IsAdministrator()) { Kernel.ConsoleWriteLine("Administrator privileges are required to terminate processes."); return true; }
            int pid = PlatformText.ParseUnsigned(line + argument, length - argument);
            Kernel.ConsoleWriteLine(pid > 0 && ProcessManagement.Terminate(pid) ? "Process terminated." : "Process could not be terminated.");
            return true;
        }
        if (PlatformText.EqualsLiteral(line, commandLength, "reg"))
        {
            ExecuteRegistry(line + argument, length - argument, IsAdministrator());
            return true;
        }
        if (PlatformText.EqualsLiteral(line, commandLength, "volume"))
        {
            if (argument >= length) SoundManager.PrintStatus();
            else if (PlatformText.EqualsLiteral(line + argument, length - argument, "mute")) { SoundManager.ToggleMute(); SoundManager.PrintStatus(); }
            else
            {
                int volume = PlatformText.ParseUnsigned(line + argument, length - argument);
                Kernel.ConsoleWriteLine(SoundManager.SetVolume(volume) ? "Volume updated." : "usage: volume 0-100 | mute");
            }
            return true;
        }
        if (PlatformText.EqualsLiteral(line, commandLength, "beep"))
        {
            SoundManager.Beep(880, 100);
            return true;
        }
        if (PlatformText.EqualsLiteral(line, commandLength, "usb")) { UsbManager.PrintStatus(); return true; }
        if (PlatformText.EqualsLiteral(line, commandLength, "hal")) { HardwareAbstractionLayer.PrintInventory(); return true; }
        if (PlatformText.EqualsLiteral(line, commandLength, "ipc")) { IpcManager.PrintStatus(); return true; }
        if (PlatformText.EqualsLiteral(line, commandLength, "programs")) { InstalledProgramManager.Print(); return true; }
        if (PlatformText.EqualsLiteral(line, commandLength, "update")) { SecureUpdateManager.PrintStatus(); return true; }
        if (PlatformText.EqualsLiteral(line, commandLength, "eventlog") ||
            PlatformText.EqualsLiteral(line, commandLength, "eventvwr")) { SystemLogManager.Print(); return true; }
        if (PlatformText.EqualsLiteral(line, commandLength, "browser"))
        {
            if (argument >= length) Kernel.ConsoleWriteLine("usage: browser http://host/path");
            else
            {
                bool ok = BrowserEngine.Navigate(line + argument, length - argument);
                Kernel.ConsoleWriteLine(ok ? "Browser request completed; open Fusion Browser to view it." : "Browser request failed or was blocked by policy.");
            }
            return true;
        }
        return false;
    }

    private static void ExecuteService(byte* arguments, int length)
    {
        int commandLength = PlatformText.TokenLength(arguments, length, 0);
        int nameStart = commandLength;
        while (nameStart < length && arguments[nameStart] == (byte)' ') nameStart++;
        int nameLength = PlatformText.TokenLength(arguments, length, nameStart);
        if (commandLength == 0 || PlatformText.EqualsLiteral(arguments, commandLength, "list") ||
            PlatformText.EqualsLiteral(arguments, commandLength, "status")) { ServiceManager.Print(); return; }
        if (nameLength == 0) { Kernel.ConsoleWriteLine("usage: service start|stop|restart|enable|disable NAME"); return; }
        int index = ServiceManager.Find(arguments + nameStart, nameLength);
        if (index < 0) { Kernel.ConsoleWriteLine("Service not found."); return; }
        bool result;
        if (PlatformText.EqualsLiteral(arguments, commandLength, "start")) result = ServiceManager.Start(index);
        else if (PlatformText.EqualsLiteral(arguments, commandLength, "stop")) result = ServiceManager.Stop(index);
        else if (PlatformText.EqualsLiteral(arguments, commandLength, "restart")) result = ServiceManager.Restart(index);
        else if (PlatformText.EqualsLiteral(arguments, commandLength, "enable")) result = ServiceManager.SetStartMode(index, PlatformServiceStartMode.Automatic);
        else if (PlatformText.EqualsLiteral(arguments, commandLength, "disable")) result = ServiceManager.SetStartMode(index, PlatformServiceStartMode.Disabled);
        else { Kernel.ConsoleWriteLine("Unknown service operation."); return; }
        Kernel.ConsoleWriteLine(result ? "Service operation completed." : "Service operation was rejected or failed.");
    }

    private static bool IsAdministrator() =>
        Kernel.RequireAdministratorElevation("modify protected platform services");

    private static void ExecuteRegistry(byte* arguments, int length, bool administrator)
    {
        int operationLength = PlatformText.TokenLength(arguments, length, 0);
        int keyStart = operationLength;
        while (keyStart < length && arguments[keyStart] == (byte)' ') keyStart++;
        int keyLength = PlatformText.TokenLength(arguments, length, keyStart);
        int nameStart = keyStart + keyLength;
        while (nameStart < length && arguments[nameStart] == (byte)' ') nameStart++;
        int nameLength = PlatformText.TokenLength(arguments, length, nameStart);
        int valueStart = nameStart + nameLength;
        while (valueStart < length && arguments[valueStart] == (byte)' ') valueStart++;
        int valueLength = length - valueStart;
        if (operationLength == 0 || PlatformText.EqualsLiteral(arguments, operationLength, "query"))
        {
            SystemRegistry.Print(keyLength > 0 ? arguments + keyStart : null, keyLength);
            return;
        }
        if (PlatformText.EqualsLiteral(arguments, operationLength, "add"))
        {
            if (!administrator) { Kernel.ConsoleWriteLine("Administrator privileges are required to modify the registry."); return; }
            if (keyLength == 0 || nameLength == 0 || valueLength == 0) { Kernel.ConsoleWriteLine("usage: reg add KEY NAME VALUE"); return; }
            Kernel.ConsoleWriteLine(SystemRegistry.SetValue(arguments + keyStart, keyLength,
                arguments + nameStart, nameLength, RegistryValueType.String,
                arguments + valueStart, valueLength) ? "Registry value saved." : "Registry update failed.");
            return;
        }
        if (PlatformText.EqualsLiteral(arguments, operationLength, "delete"))
        {
            if (!administrator) { Kernel.ConsoleWriteLine("Administrator privileges are required to modify the registry."); return; }
            if (keyLength == 0 || nameLength == 0) { Kernel.ConsoleWriteLine("usage: reg delete KEY NAME"); return; }
            Kernel.ConsoleWriteLine(SystemRegistry.DeleteValue(arguments + keyStart, keyLength,
                arguments + nameStart, nameLength) ? "Registry value deleted." : "Registry value not found.");
            return;
        }
        Kernel.ConsoleWriteLine("usage: reg query [KEY] | reg add KEY NAME VALUE | reg delete KEY NAME");
    }
}

internal static unsafe class ProcessManagement
{
    internal static int Snapshot(ProcessSnapshot* destination, int capacity)
    {
        return ProtectedExecution.CopyProcessSnapshots(destination, capacity);
    }

    internal static bool Terminate(int processId)
    {
        if (processId >= 1000 && processId < 1000 + ServiceManager.Count)
        {
            int index = processId - 1000;
            return ServiceManager.Stop(index);
        }
        return ProtectedExecution.TerminateProcess(processId);
    }

    internal static void PrintAll()
    {
        Kernel.ConsoleWriteLine("PID    TYPE       STATE       NAME");
        PlatformServiceSnapshot* service = stackalloc PlatformServiceSnapshot[1];
        for (int index = 0; index < ServiceManager.Count; index++)
        {
            *service = default;
            ServiceManager.GetSnapshot(index, service);
            Kernel.ConsoleWriteUnsigned((ulong)service->ProcessId); Kernel.ConsoleWrite("  SERVICE    ");
            Kernel.ConsoleWrite(ServiceManager.ServiceStateText(service->State)); Kernel.ConsoleWrite("  ");
            Kernel.ConsoleWriteAscii(service->Name, PlatformText.Length(service->Name, 24)); Kernel.ConsoleWriteLine("");
        }
        ProcessSnapshot* snapshots = stackalloc ProcessSnapshot[32];
        int count = ProtectedExecution.CopyProcessSnapshots(snapshots, 32);
        for (int index = 0; index < count; index++)
        {
            Kernel.ConsoleWriteUnsigned((ulong)snapshots[index].ProcessId); Kernel.ConsoleWrite("  RING3      ");
            Kernel.ConsoleWrite(ProcessStateText(snapshots[index].State)); Kernel.ConsoleWrite("  ");
            Kernel.ConsoleWriteAscii(snapshots[index].Name, PlatformText.Length(snapshots[index].Name, 32)); Kernel.ConsoleWriteLine("");
        }
    }

    internal static string ProcessStateText(UserProcessState state)
    {
        return state == UserProcessState.Running ? "RUNNING" : state == UserProcessState.Ready ? "READY" :
            state == UserProcessState.Blocked ? "BLOCKED" : state == UserProcessState.Exited ? "EXITED" :
            state == UserProcessState.Faulted ? "FAULTED" : state == UserProcessState.Created ? "CREATED" : "EMPTY";
    }
}

internal static unsafe class PlatformText
{
    internal static void Zero(byte* destination, nuint length)
    {
        if (destination == null) return;
        for (nuint index = 0; index < length; index++) destination[index] = 0;
    }

    internal static int Copy(byte* destination, int capacity, string text)
    {
        if (destination == null || capacity <= 0 || text == null) return 0;
        fixed (char* characters = text)
        {
            int length = text.Length;
            if (length < 0 || length > 0x00100000) return 0;
            int count = length < capacity - 1 ? length : capacity - 1;
            for (int index = 0; index < count; index++) destination[index] = characters[index] <= 0x7F ? (byte)characters[index] : (byte)'?';
            destination[count] = 0;
            return count;
        }
    }

    internal static int CopyBytes(byte* destination, int capacity, byte* source, int length)
    {
        if (destination == null || capacity <= 0 || source == null || length < 0) return 0;
        int count = length < capacity - 1 ? length : capacity - 1;
        for (int index = 0; index < count; index++) destination[index] = source[index];
        destination[count] = 0;
        return count;
    }

    internal static int Length(byte* value, int capacity)
    {
        if (value == null) return 0;
        int length = 0;
        while (length < capacity && value[length] != 0) length++;
        return length;
    }

    internal static bool Equals(byte* left, int leftLength, byte* right, int rightLength)
    {
        if (left == null || right == null || leftLength != rightLength) return false;
        for (int index = 0; index < leftLength; index++)
        {
            byte a = ToUpper(left[index]);
            byte b = ToUpper(right[index]);
            if (a != b) return false;
        }
        return true;
    }

    internal static bool EqualsLiteral(byte* value, int valueLength, string literal)
    {
        if (literal == null || value == null) return false;
        fixed (char* characters = literal)
        {
            int length = literal.Length;
            if (length != valueLength) return false;
            for (int index = 0; index < length; index++)
            {
                byte left = ToUpper(value[index]);
                char right = characters[index];
                if (right >= 'a' && right <= 'z') right = (char)(right - 32);
                if (left != (byte)right) return false;
            }
            return true;
        }
    }

    internal static bool EqualsLiteral(byte* value, int capacity, string literal, bool nullTerminated)
    {
        return EqualsLiteral(value, nullTerminated ? Length(value, capacity) : capacity, literal);
    }

    internal static bool StartsWith(byte* value, int length, string literal)
    {
        if (value == null || literal == null) return false;
        fixed (char* characters = literal)
        {
            int literalLength = literal.Length;
            if (literalLength < 0 || literalLength > length) return false;
            for (int index = 0; index < literalLength; index++)
            {
                byte left = ToUpper(value[index]);
                char right = characters[index];
                if (right >= 'a' && right <= 'z') right = (char)(right - 32);
                if (left != (byte)right) return false;
            }
            return true;
        }
    }

    internal static bool StartsWithBytes(byte* value, int length, byte* prefix, int prefixLength)
    {
        if (value == null || prefix == null || prefixLength > length) return false;
        for (int index = 0; index < prefixLength; index++) if (ToUpper(value[index]) != ToUpper(prefix[index])) return false;
        return true;
    }

    internal static int IndexOf(byte* value, int length, byte target, int start)
    {
        if (value == null || start < 0) return -1;
        for (int index = start; index < length; index++) if (value[index] == target) return index;
        return -1;
    }

    internal static int FindLiteral(byte* value, int length, string literal)
    {
        if (value == null || literal == null) return -1;
        fixed (char* characters = literal)
        {
            int literalLength = literal.Length;
            for (int start = 0; start + literalLength <= length; start++)
            {
                bool match = true;
                for (int index = 0; index < literalLength; index++)
                    if (ToUpper(value[start + index]) != ToUpper((byte)characters[index])) { match = false; break; }
                if (match) return start;
            }
        }
        return -1;
    }

    internal static int FieldLength(byte* line, int length, int start)
    {
        int position = start;
        while (position < length && line[position] != (byte)';' && line[position] != (byte)'\r' && line[position] != (byte)'\n') position++;
        return position - start;
    }

    internal static int TokenLength(byte* value, int length, int start)
    {
        int position = start;
        while (position < length && value[position] != (byte)' ') position++;
        return position - start;
    }

    internal static int ParseUnsigned(byte* value, int length)
    {
        if (value == null || length <= 0) return -1;
        int result = 0;
        int digits = 0;
        for (int index = 0; index < length; index++)
        {
            byte current = value[index];
            if (current < (byte)'0' || current > (byte)'9') break;
            if (result > 214748364) return -1;
            result = result * 10 + current - (byte)'0';
            digits++;
        }
        return digits == 0 ? -1 : result;
    }

    internal static void Append(byte* destination, int capacity, ref int position, string text)
    {
        if (destination == null || text == null) return;
        fixed (char* characters = text)
        {
            int length = text.Length;
            for (int index = 0; index < length && position < capacity; index++)
                destination[position++] = characters[index] <= 0x7F ? (byte)characters[index] : (byte)'?';
        }
    }

    internal static void AppendByte(byte* destination, int capacity, ref int position, byte value)
    {
        if (position < capacity) destination[position++] = value;
    }

    internal static void AppendBytes(byte* destination, int capacity, ref int position, byte* source, int length)
    {
        for (int index = 0; index < length && position < capacity; index++) destination[position++] = source[index];
    }

    internal static void AppendUnsigned(byte* destination, int capacity, ref int position, uint value)
    {
        byte* reverse = stackalloc byte[10];
        int count = 0;
        if (value == 0) reverse[count++] = (byte)'0';
        while (value != 0 && count < 10) { reverse[count++] = (byte)('0' + value % 10); value /= 10; }
        while (count > 0 && position < capacity) destination[position++] = reverse[--count];
    }

    internal static void AppendUnsigned64(byte* destination, int capacity, ref int position, ulong value)
    {
        byte* reverse = stackalloc byte[24];
        int count = 0;
        if (value == 0) reverse[count++] = (byte)'0';
        while (value != 0 && count < 24)
        {
            reverse[count++] = (byte)('0' + (value % 10));
            value /= 10;
        }
        while (count > 0 && position < capacity) destination[position++] = reverse[--count];
    }

    internal static int FindHeaderEnd(byte* response, int length)
    {
        for (int index = 0; index + 3 < length; index++)
            if (response[index] == (byte)'\r' && response[index + 1] == (byte)'\n' &&
                response[index + 2] == (byte)'\r' && response[index + 3] == (byte)'\n') return index + 4;
        return -1;
    }

    private static byte ToUpper(byte value) => value >= (byte)'a' && value <= (byte)'z' ? (byte)(value - 32) : value;
}
