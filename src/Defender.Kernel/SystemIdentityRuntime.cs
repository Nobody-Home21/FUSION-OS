using System;
using System.Runtime.InteropServices;

/// <summary>
/// Persistent machine identity shared by the desktop, DHCP client, shell, and
/// compatibility providers. The computer-name limit intentionally follows the
/// 15-byte NetBIOS-compatible form used by Windows XP workgroup deployments.
/// </summary>
internal static unsafe class SystemIdentityRuntime
{
    internal const int MaximumComputerNameLength = 15;
    internal const int MaximumWorkgroupLength = 15;
    private const int BufferCapacity = 16;
    private const int ConfigurationCapacity = 4096;

    [StructLayout(LayoutKind.Sequential)]
    private struct IdentityStorage
    {
        internal fixed byte ComputerName[BufferCapacity];
        internal fixed byte Workgroup[BufferCapacity];
    }

    private static IdentityStorage s_storage;
    private static int s_computerNameLength;
    private static int s_workgroupLength;
    private static byte s_initialized;
    private static byte s_restartRequired;
    private static int s_lastError;

    internal static bool IsInitialized => s_initialized != 0;
    internal static bool RestartRequired => s_restartRequired != 0;
    internal static int LastError => s_lastError;
    internal static int ComputerNameLength => s_computerNameLength;
    internal static int WorkgroupLength => s_workgroupLength;

    internal static bool Initialize()
    {
        SetDefaultIdentity();
        s_lastError = 0;
        s_restartRequired = 0;

        bool loaded = false;
        bool repair = false;
        if (StorageStack.IsMounted)
        {
            byte* path = stackalloc byte[32];
            int pathLength = CopyLiteral(path, 32, "CONFIG/SYSTEM.CFG");
            byte* configuration = stackalloc byte[ConfigurationCapacity];
            Zero(configuration, ConfigurationCapacity);
            if (StorageStack.ReadFile(path, pathLength, configuration,
                ConfigurationCapacity, out int bytesRead))
            {
                loaded = LoadConfiguration(configuration, bytesRead);
                repair = !loaded;
            }
            else
            {
                repair = true;
            }
        }

        s_initialized = 1;
        if (!repair) return true;
        if (!StorageStack.IsMounted) return true;
        if (!StorageStack.IsWritable)
        {
            s_lastError = 3;
            return false;
        }
        if (Persist()) return true;
        s_lastError = 4;
        return false;
    }

    internal static int CopyComputerName(byte* destination, int capacity)
    {
        if (destination == null || capacity <= 0) return 0;
        int length = s_computerNameLength;
        if (length >= capacity) length = capacity - 1;
        fixed (byte* source = s_storage.ComputerName)
        {
            for (int index = 0; index < length; index++) destination[index] = source[index];
        }
        destination[length] = 0;
        return length;
    }

    internal static int CopyWorkgroup(byte* destination, int capacity)
    {
        if (destination == null || capacity <= 0) return 0;
        int length = s_workgroupLength;
        if (length >= capacity) length = capacity - 1;
        fixed (byte* source = s_storage.Workgroup)
        {
            for (int index = 0; index < length; index++) destination[index] = source[index];
        }
        destination[length] = 0;
        return length;
    }

    internal static bool TrySetIdentity(byte* computerName, int computerNameLength,
        byte* workgroup, int workgroupLength)
    {
        s_lastError = 0;
        if (!ValidateComputerName(computerName, computerNameLength))
        {
            s_lastError = 1;
            return false;
        }
        if (!ValidateWorkgroup(workgroup, workgroupLength))
        {
            s_lastError = 2;
            return false;
        }
        if (!StorageStack.IsMounted)
        {
            s_lastError = 5;
            return false;
        }
        if (!StorageStack.IsWritable)
        {
            s_lastError = 3;
            return false;
        }

        byte* oldComputerName = stackalloc byte[BufferCapacity];
        byte* oldWorkgroup = stackalloc byte[BufferCapacity];
        int oldComputerNameLength = CopyComputerName(oldComputerName, BufferCapacity);
        int oldWorkgroupLength = CopyWorkgroup(oldWorkgroup, BufferCapacity);
        bool changed = !EqualsCanonical(oldComputerName, oldComputerNameLength,
                computerName, computerNameLength) ||
            !EqualsCanonical(oldWorkgroup, oldWorkgroupLength, workgroup, workgroupLength);
        if (!changed) return true;

        StoreCanonicalComputerName(computerName, computerNameLength);
        StoreCanonicalWorkgroup(workgroup, workgroupLength);
        if (!Persist())
        {
            StoreCanonicalComputerName(oldComputerName, oldComputerNameLength);
            StoreCanonicalWorkgroup(oldWorkgroup, oldWorkgroupLength);
            s_lastError = 4;
            return false;
        }

        s_restartRequired = 1;
        return true;
    }

    internal static bool ValidateComputerName(byte* value, int length)
    {
        if (value == null || length <= 0 || length > MaximumComputerNameLength) return false;
        if (value[0] == (byte)'-' || value[length - 1] == (byte)'-') return false;
        bool hasLetter = false;
        for (int index = 0; index < length; index++)
        {
            byte character = ToUpper(value[index]);
            if (character >= (byte)'A' && character <= (byte)'Z') hasLetter = true;
            else if (character >= (byte)'0' && character <= (byte)'9') { }
            else if (character != (byte)'-') return false;
        }
        return hasLetter;
    }

    internal static bool ValidateWorkgroup(byte* value, int length)
    {
        if (value == null || length <= 0 || length > MaximumWorkgroupLength) return false;
        if (value[0] == (byte)'-' || value[length - 1] == (byte)'-') return false;
        for (int index = 0; index < length; index++)
        {
            byte character = ToUpper(value[index]);
            bool valid = (character >= (byte)'A' && character <= (byte)'Z') ||
                (character >= (byte)'0' && character <= (byte)'9') ||
                character == (byte)'-' || character == (byte)'_';
            if (!valid) return false;
        }
        return true;
    }

    internal static void ClearRestartRequired() => s_restartRequired = 0;

    private static void SetDefaultIdentity()
    {
        byte* computerName = stackalloc byte[BufferCapacity];
        byte* workgroup = stackalloc byte[BufferCapacity];
        int computerNameLength = CopyLiteral(computerName, BufferCapacity, "DEFENDER-PC");
        int workgroupLength = CopyLiteral(workgroup, BufferCapacity, "WORKGROUP");
        StoreCanonicalComputerName(computerName, computerNameLength);
        StoreCanonicalWorkgroup(workgroup, workgroupLength);
    }

    private static bool LoadConfiguration(byte* configuration, int length)
    {
        if (configuration == null || length <= 0 ||
            !StartsWith(configuration, length, "DEFENDER-SYSTEM-V1")) return false;

        byte* computerName = stackalloc byte[BufferCapacity];
        byte* workgroup = stackalloc byte[BufferCapacity];
        int computerNameLength = ReadValue(configuration, length, "COMPUTERNAME=",
            computerName, BufferCapacity);
        int workgroupLength = ReadValue(configuration, length, "WORKGROUP=",
            workgroup, BufferCapacity);
        if (!ValidateComputerName(computerName, computerNameLength) ||
            !ValidateWorkgroup(workgroup, workgroupLength)) return false;

        StoreCanonicalComputerName(computerName, computerNameLength);
        StoreCanonicalWorkgroup(workgroup, workgroupLength);
        return true;
    }

    private static bool Persist()
    {
        if (!StorageStack.IsMounted) return true;
        if (!StorageStack.IsWritable) return false;

        byte* configuration = stackalloc byte[ConfigurationCapacity];
        Zero(configuration, ConfigurationCapacity);
        int position = 0;
        AppendLiteral(configuration, ConfigurationCapacity, ref position,
            "DEFENDER-SYSTEM-V1\r\nCOMPUTERNAME=");
        fixed (byte* computerName = s_storage.ComputerName)
            AppendBytes(configuration, ConfigurationCapacity, ref position,
                computerName, s_computerNameLength);
        AppendLiteral(configuration, ConfigurationCapacity, ref position, "\r\nWORKGROUP=");
        fixed (byte* workgroup = s_storage.Workgroup)
            AppendBytes(configuration, ConfigurationCapacity, ref position,
                workgroup, s_workgroupLength);
        AppendLiteral(configuration, ConfigurationCapacity, ref position,
            "\r\nDESCRIPTION=Fusion OS Workstation\r\n");

        byte* path = stackalloc byte[32];
        int pathLength = CopyLiteral(path, 32, "CONFIG/SYSTEM.CFG");
        if (StorageStack.WriteExistingFile(path, pathLength, configuration, ConfigurationCapacity))
            return true;
        return StorageStack.CreateFile(path, pathLength, configuration,
            ConfigurationCapacity, true) == StorageOperationResult.Success;
    }

    private static void StoreCanonicalComputerName(byte* source, int length)
    {
        fixed (byte* destination = s_storage.ComputerName)
        {
            Zero(destination, BufferCapacity);
            for (int index = 0; index < length && index < MaximumComputerNameLength; index++)
                destination[index] = ToUpper(source[index]);
        }
        s_computerNameLength = length > MaximumComputerNameLength ? MaximumComputerNameLength : length;
    }

    private static void StoreCanonicalWorkgroup(byte* source, int length)
    {
        fixed (byte* destination = s_storage.Workgroup)
        {
            Zero(destination, BufferCapacity);
            for (int index = 0; index < length && index < MaximumWorkgroupLength; index++)
                destination[index] = ToUpper(source[index]);
        }
        s_workgroupLength = length > MaximumWorkgroupLength ? MaximumWorkgroupLength : length;
    }

    private static bool EqualsCanonical(byte* left, int leftLength, byte* right, int rightLength)
    {
        if (leftLength != rightLength) return false;
        for (int index = 0; index < leftLength; index++)
            if (ToUpper(left[index]) != ToUpper(right[index])) return false;
        return true;
    }

    private static int ReadValue(byte* configuration, int length, string key,
        byte* destination, int capacity)
    {
        if (configuration == null || destination == null || capacity <= 0) return 0;
        int keyLength = key.Length;
        int lineStart = 0;
        for (int index = 0; index <= length; index++)
        {
            bool lineEnd = index == length || configuration[index] == 0 ||
                configuration[index] == (byte)'\n';
            if (!lineEnd) continue;
            int lineLength = index - lineStart;
            if (lineLength > 0 && configuration[lineStart + lineLength - 1] == (byte)'\r')
                lineLength--;
            if (lineLength >= keyLength && Matches(configuration + lineStart, key))
            {
                int valueLength = lineLength - keyLength;
                if (valueLength >= capacity) valueLength = capacity - 1;
                for (int character = 0; character < valueLength; character++)
                    destination[character] = configuration[lineStart + keyLength + character];
                destination[valueLength] = 0;
                return valueLength;
            }
            lineStart = index + 1;
        }
        destination[0] = 0;
        return 0;
    }

    private static bool StartsWith(byte* data, int length, string value)
    {
        if (data == null || value == null || length < value.Length) return false;
        return Matches(data, value);
    }

    private static bool Matches(byte* data, string value)
    {
        if (data == null || value == null) return false;
        for (int index = 0; index < value.Length; index++)
            if (data[index] != (byte)value[index]) return false;
        return true;
    }

    private static int CopyLiteral(byte* destination, int capacity, string value)
    {
        if (destination == null || capacity <= 0 || value == null) return 0;
        int length = value.Length;
        if (length >= capacity) length = capacity - 1;
        for (int index = 0; index < length; index++) destination[index] = (byte)value[index];
        destination[length] = 0;
        return length;
    }

    private static void AppendLiteral(byte* destination, int capacity, ref int position,
        string value)
    {
        if (destination == null || value == null) return;
        for (int index = 0; index < value.Length && position < capacity; index++)
            destination[position++] = (byte)value[index];
    }

    private static void AppendBytes(byte* destination, int capacity, ref int position,
        byte* source, int length)
    {
        if (destination == null || source == null || length <= 0) return;
        for (int index = 0; index < length && position < capacity; index++)
            destination[position++] = source[index];
    }

    private static byte ToUpper(byte value)
    {
        return value >= (byte)'a' && value <= (byte)'z'
            ? (byte)(value - ((byte)'a' - (byte)'A')) : value;
    }

    private static void Zero(byte* destination, int length)
    {
        if (destination == null || length <= 0) return;
        for (int index = 0; index < length; index++) destination[index] = 0;
    }
}
