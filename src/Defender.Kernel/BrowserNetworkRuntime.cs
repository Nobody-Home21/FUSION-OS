using System;

internal enum BrowserNetworkError : int
{
    None = 0,
    InvalidUrl = 1,
    AdapterUnavailable = 2,
    LinkDown = 3,
    AddressUnavailable = 4,
    DnsFailure = 5,
    TcpFailure = 6,
    HttpFailure = 7,
    TlsProviderUnavailable = 8,
    TlsValidationFailure = 9,
    ProxyFailure = 10,
    StorageFailure = 11,
    ResponseTooLarge = 12,
    InsecureRedirectBlocked = 13,
    RedirectFailure = 14
}

internal static unsafe class BrowserNetworkRuntime
{
    private const int HostCapacity = 128;
    private const int PathCapacity = 256;
    private static byte* s_proxyHost;
    private static int s_proxyHostLength;
    private static ushort s_proxyPort;
    private static bool s_initialized;
    private static BrowserNetworkError s_lastError;
    private static int s_lastStatus;
    private static int s_lastBytes;

    internal static BrowserNetworkError LastError => s_lastError;
    internal static int LastStatus => s_lastStatus;
    internal static int LastBytes => s_lastBytes;
    internal static bool ProxyEnabled => s_proxyHostLength > 0 && s_proxyPort != 0;
    internal static byte* ProxyHost => s_proxyHost;
    internal static int ProxyHostLength => s_proxyHostLength;
    internal static ushort ProxyPort => s_proxyPort;

    internal static bool Initialize()
    {
        if (s_initialized) return true;
        s_proxyHost = (byte*)Kernel.AllocateKernelMemory(HostCapacity, 16);
        if (s_proxyHost == null) return false;
        for (int index = 0; index < HostCapacity; index++) s_proxyHost[index] = 0;
        s_proxyHostLength = 0;
        s_proxyPort = 0;
        LoadConfiguration();
        s_initialized = true;
        return true;
    }

    internal static bool ConfigureProxyPersistent(byte* host, int hostLength, ushort port)
    {
        if (!s_initialized && !Initialize()) return false;
        if (host == null || hostLength <= 0 || hostLength >= HostCapacity || port == 0) return false;
        byte* content = stackalloc byte[256];
        int position = 0;
        Append(content, 256, ref position, "PROXY_HOST=");
        for (int index = 0; index < hostLength && position < 240; index++) content[position++] = host[index];
        Append(content, 256, ref position, "\nPROXY_PORT=");
        AppendUnsigned(content, 256, ref position, port);
        Append(content, 256, ref position, "\n");
        byte* configPath = stackalloc byte[32];
        int configPathLength = Copy(configPath, 32, "CONFIG/BROWSER.CFG");
        if (StorageStack.CreateFile(configPath, configPathLength, content, position, true) != StorageOperationResult.Success)
            return false;
        for (int index = 0; index < HostCapacity; index++) s_proxyHost[index] = 0;
        for (int index = 0; index < hostLength; index++) s_proxyHost[index] = host[index];
        s_proxyHostLength = hostLength;
        s_proxyPort = port;
        return true;
    }

    internal static bool DisableProxyPersistent()
    {
        if (!s_initialized && !Initialize()) return false;
        byte* content = stackalloc byte[32];
        int length = Copy(content, 32, "PROXY_HOST=\nPROXY_PORT=0\n");
        byte* configPath = stackalloc byte[32];
        int configPathLength = Copy(configPath, 32, "CONFIG/BROWSER.CFG");
        if (StorageStack.CreateFile(configPath, configPathLength, content, length, true) != StorageOperationResult.Success)
            return false;
        for (int index = 0; index < HostCapacity; index++) s_proxyHost[index] = 0;
        s_proxyHostLength = 0;
        s_proxyPort = 0;
        return true;
    }

    internal static void PrintStatus()
    {
        Kernel.ConsoleWrite("Browser HTTP proxy: ");
        if (!ProxyEnabled)
        {
            Kernel.ConsoleWriteLine("DIRECT");
            return;
        }
        Kernel.ConsoleWriteAscii(s_proxyHost, s_proxyHostLength);
        Kernel.ConsoleWrite(":");
        Kernel.ConsoleWriteUnsigned(s_proxyPort);
        Kernel.ConsoleWriteLine("");
    }

    internal static bool Fetch(byte* host, int hostLength, byte* path, int pathLength, bool https,
        byte* destination, int capacity, out int received, out int statusCode)
    {
        received = 0;
        statusCode = 0;
        s_lastError = BrowserNetworkError.None;
        s_lastStatus = 0;
        s_lastBytes = 0;
        if (!s_initialized && !Initialize())
        {
            s_lastError = BrowserNetworkError.StorageFailure;
            return false;
        }
        if (host == null || hostLength <= 0 || hostLength >= HostCapacity || destination == null || capacity <= 0)
        {
            s_lastError = BrowserNetworkError.InvalidUrl;
            return false;
        }
        if (!NetworkStack.IsInitialized)
        {
            s_lastError = BrowserNetworkError.AdapterUnavailable;
            return false;
        }
        if (!NetworkStack.LinkUp)
        {
            s_lastError = BrowserNetworkError.LinkDown;
            return false;
        }
        if (!NetworkStack.IsConfigured)
        {
            NetworkStack.BeginAutomaticConfiguration();
            s_lastError = BrowserNetworkError.AddressUnavailable;
            return false;
        }

        bool fetched;
        if (https)
        {
            // HTTPS uses one serialized, direct Ring-3 service transition. It is
            // intentionally independent of the timer-driven native scheduler so a
            // network wait cannot transfer ownership away from the desktop boot/UI
            // context.
            if (!ChromiumTlsRuntime.ExecutionReady)
            {
                s_lastError = BrowserNetworkError.TlsProviderUnavailable;
                return false;
            }
            if (!ChromiumTlsBroker.ProviderReady &&
                !ChromiumTlsBroker.RefreshProviderAvailability())
            {
                s_lastError = BrowserNetworkError.TlsProviderUnavailable;
                return false;
            }
            fetched = MediaHttpsFetch.TryGet(host, hostLength, path, pathLength, destination, capacity,
                out received, out statusCode);
            if (!fetched)
            {
                if (ChromiumTlsRuntime.LastFailureWasDns) s_lastError = BrowserNetworkError.DnsFailure;
                else if (ChromiumTlsRuntime.LastFailureWasTcp) s_lastError = BrowserNetworkError.TcpFailure;
                else s_lastError = BrowserNetworkError.TlsValidationFailure;
            }
        }
        else if (ProxyEnabled)
        {
            fetched = NetworkStack.HttpGetToBufferProxy(s_proxyHost, s_proxyHostLength, s_proxyPort,
                host, hostLength, path, pathLength, destination, capacity, out received, out statusCode);
            if (!fetched) s_lastError = BrowserNetworkError.ProxyFailure;
        }
        else
        {
            fetched = NetworkStack.HttpGetToBuffer(host, hostLength, path, pathLength,
                destination, capacity, out received, out statusCode);
            if (!fetched) s_lastError = BrowserNetworkError.HttpFailure;
        }

        if (fetched && received >= capacity - 1)
        {
            fetched = false;
            s_lastError = BrowserNetworkError.ResponseTooLarge;
        }
        else if (fetched && !NormalizeHttpResponse(destination, ref received))
        {
            fetched = false;
            s_lastError = BrowserNetworkError.HttpFailure;
        }
        s_lastStatus = statusCode;
        s_lastBytes = received;
        if (fetched && statusCode >= 400) s_lastError = BrowserNetworkError.HttpFailure;
        return fetched;
    }

    internal static int ReadHeaderValue(byte* response, int length, string name, byte* destination, int capacity)
    {
        if (response == null || length <= 0 || destination == null || capacity <= 0) return 0;
        int headerEnd = PlatformText.FindHeaderEnd(response, length);
        if (headerEnd < 0) return 0;
        fixed (char* nameCharacters = name)
        {
            int nameLength = name.Length;
            int lineStart = 0;
            while (lineStart < headerEnd)
            {
                int lineEnd = lineStart;
                while (lineEnd < headerEnd && response[lineEnd] != (byte)'\r' && response[lineEnd] != (byte)'\n') lineEnd++;
                int lineLength = lineEnd - lineStart;
                if (lineLength > nameLength + 1 && response[lineStart + nameLength] == (byte)':')
                {
                    bool match = true;
                    for (int index = 0; index < nameLength; index++)
                    {
                        byte left = response[lineStart + index];
                        byte right = (byte)nameCharacters[index];
                        if (left >= (byte)'a' && left <= (byte)'z') left -= 32;
                        if (right >= (byte)'a' && right <= (byte)'z') right -= 32;
                        if (left != right) { match = false; break; }
                    }
                    if (match)
                    {
                        int cursor = lineStart + nameLength + 1;
                        while (cursor < lineEnd && (response[cursor] == (byte)' ' || response[cursor] == (byte)'\t')) cursor++;
                        int output = 0;
                        while (cursor < lineEnd && output < capacity - 1) destination[output++] = response[cursor++];
                        destination[output] = 0;
                        return output;
                    }
                }
                while (lineEnd < headerEnd && (response[lineEnd] == (byte)'\r' || response[lineEnd] == (byte)'\n')) lineEnd++;
                lineStart = lineEnd;
            }
        }
        destination[0] = 0;
        return 0;
    }

    private static bool NormalizeHttpResponse(byte* response, ref int length)
    {
        int bodyOffset = PlatformText.FindHeaderEnd(response, length);
        if (bodyOffset < 0 || bodyOffset > length) return false;
        byte* value = stackalloc byte[64];
        int transferLength = ReadHeaderValue(response, length, "Transfer-Encoding", value, 64);
        if (transferLength > 0 && ContainsAsciiInsensitive(value, transferLength, "chunked"))
            return DecodeChunkedBody(response, bodyOffset, ref length);
        int contentLength = ReadHeaderValue(response, length, "Content-Length", value, 64);
        if (contentLength > 0)
        {
            ulong expected = 0;
            for (int index = 0; index < contentLength; index++)
            {
                byte character = value[index];
                if (character < (byte)'0' || character > (byte)'9') return false;
                expected = expected * 10UL + (ulong)(character - (byte)'0');
                if (expected > 0x7FFFFFFFUL) return false;
            }
            if ((ulong)(length - bodyOffset) < expected) return false;
            length = bodyOffset + (int)expected;
            response[length] = 0;
        }
        return true;
    }

    private static bool DecodeChunkedBody(byte* response, int bodyOffset, ref int length)
    {
        int read = bodyOffset;
        int write = bodyOffset;
        while (read < length)
        {
            ulong chunkBytes = 0;
            int digits = 0;
            bool extension = false;
            while (read < length && response[read] != (byte)'\r' && response[read] != (byte)'\n')
            {
                byte value = response[read++];
                if (value == (byte)';') { extension = true; continue; }
                if (extension || value == (byte)' ' || value == (byte)'\t') continue;
                int digit;
                if (value >= (byte)'0' && value <= (byte)'9') digit = value - (byte)'0';
                else if (value >= (byte)'a' && value <= (byte)'f') digit = value - (byte)'a' + 10;
                else if (value >= (byte)'A' && value <= (byte)'F') digit = value - (byte)'A' + 10;
                else return false;
                if (chunkBytes > 0x0FFFFFFFUL) return false;
                chunkBytes = (chunkBytes << 4) | (uint)digit;
                digits++;
            }
            if (digits == 0) return false;
            if (read < length && response[read] == (byte)'\r') read++;
            if (read >= length || response[read] != (byte)'\n') return false;
            read++;
            if (chunkBytes == 0)
            {
                length = write;
                response[length] = 0;
                return true;
            }
            if (chunkBytes > (ulong)(length - read)) return false;
            for (ulong index = 0; index < chunkBytes; index++) response[write++] = response[read++];
            if (read < length && response[read] == (byte)'\r') read++;
            if (read >= length || response[read] != (byte)'\n') return false;
            read++;
        }
        return false;
    }

    private static bool ContainsAsciiInsensitive(byte* value, int length, string token)
    {
        fixed (char* tokenCharacters = token)
        {
            int tokenLength = token.Length;
            for (int start = 0; start + tokenLength <= length; start++)
            {
                bool match = true;
                for (int index = 0; index < tokenLength; index++)
                {
                    byte left = value[start + index];
                    byte right = (byte)tokenCharacters[index];
                    if (left >= (byte)'a' && left <= (byte)'z') left -= 32;
                    if (right >= (byte)'a' && right <= (byte)'z') right -= 32;
                    if (left != right) { match = false; break; }
                }
                if (match) return true;
            }
        }
        return false;
    }

    internal static int WriteErrorPage(byte* destination, int capacity, BrowserNetworkError error,
        byte* host, int hostLength)
    {
        if (destination == null || capacity <= 0) return 0;
        int position = 0;
        Append(destination, capacity, ref position, "FUSION BROWSER COULD NOT OPEN THIS PAGE\n\n");
        Append(destination, capacity, ref position, "ERROR: ");
        Append(destination, capacity, ref position, ErrorName(error));
        Append(destination, capacity, ref position, "\nHOST: ");
        for (int index = 0; index < hostLength && position < capacity - 1; index++)
            destination[position++] = host[index];
        Append(destination, capacity, ref position, "\n\n");
        if (error == BrowserNetworkError.AdapterUnavailable)
            Append(destination, capacity, ref position, "NO SUPPORTED NIC IS ACTIVE. CHECK VMXNET3, VIRTIO, INTEL, REALTEK OR AMD PCNET HARDWARE.\n");
        else if (error == BrowserNetworkError.LinkDown)
            Append(destination, capacity, ref position, "THE ADAPTER IS PRESENT BUT THE LINK IS DOWN. CHECK THE VM OR PHYSICAL CABLE.\n");
        else if (error == BrowserNetworkError.AddressUnavailable)
            Append(destination, capacity, ref position, "DHCP IS STILL ACQUIRING AN ADDRESS. OPEN CONTROL PANEL > NETWORK FOR LIVE STATE.\n");
        else if (error == BrowserNetworkError.TlsProviderUnavailable)
        {
            Append(destination, capacity, ref position, "TLS STARTUP FAILED. THE ALWAYS-ON TLS PROVIDER COULD NOT ENTER ITS SERIALIZED RING-3 SERVICE CONTEXT; THE REQUEST WAS REJECTED.\n");
            Append(destination, capacity, ref position, "EXECUTION: ");
            Append(destination, capacity, ref position, ChromiumTlsRuntime.ExecutionReady ? "SERIALIZED TLS SERVICE READY\n" : "ALWAYS-ON TLS EXECUTION UNAVAILABLE\n");
            if (ChromiumTlsRuntime.ExecutionReady)
            {
                Append(destination, capacity, ref position, "PROVIDER IMAGE: ");
                Append(destination, capacity, ref position, ChromiumTlsRuntime.ProviderImageVerified ? "VERIFIED" : "MISSING OR INVALID");
                Append(destination, capacity, ref position, "  TRUST STORE: ");
                Append(destination, capacity, ref position, ChromiumTlsRuntime.TrustStoreVerified ? "VERIFIED" : "MISSING OR INVALID");
                Append(destination, capacity, ref position, "  ENTROPY: ");
                Append(destination, capacity, ref position, ChromiumTlsRuntime.EntropyReady ? "READY\n" : "UNAVAILABLE\n");
            }
            else
                Append(destination, capacity, ref position, "THE SEALED TLS PROVIDER OR TRUST STORE DID NOT PASS STARTUP VERIFICATION. USE AN EXPLICIT HTTP:// URL ONLY WHEN PLAINTEXT ACCESS IS INTENDED.\n");
        }
        else if (error == BrowserNetworkError.TlsValidationFailure)
        {
            Append(destination, capacity, ref position, "THE TLS TRANSACTION FAILED CLOSED. NO INSECURE DOWNGRADE WAS ATTEMPTED.\n");
            Append(destination, capacity, ref position, "TLS STAGE: ");
            Append(destination, capacity, ref position, ChromiumTlsRuntime.LastFailureStageName);
            Append(destination, capacity, ref position, "\nPROVIDER STATUS: ");
            AppendSigned(destination, capacity, ref position, ChromiumTlsRuntime.LastProviderStatus);
            Append(destination, capacity, ref position, "  SYSTEM ERROR: ");
            AppendSigned(destination, capacity, ref position, ChromiumTlsRuntime.LastSystemError);
            Append(destination, capacity, ref position, "  SSL ERROR: ");
            AppendSigned(destination, capacity, ref position, ChromiumTlsRuntime.LastSslError);
            Append(destination, capacity, ref position, "\nVERIFY RESULT: ");
            AppendSigned(destination, capacity, ref position, ChromiumTlsRuntime.LastVerifyResult);
            Append(destination, capacity, ref position, "  WALL CLOCK: ");
            AppendUnsigned64(destination, capacity, ref position, ChromiumTlsRuntime.LastWallClock);
            Append(destination, capacity, ref position, " UNIX SECONDS\n");
        }
        else if (error == BrowserNetworkError.InsecureRedirectBlocked)
            Append(destination, capacity, ref position, "THE SERVER ATTEMPTED TO REDIRECT A SECURE HTTPS REQUEST TO PLAINTEXT HTTP. THE DOWNGRADE WAS BLOCKED.\n");
        else if (error == BrowserNetworkError.RedirectFailure)
            Append(destination, capacity, ref position, "THE SERVER RETURNED AN INVALID REDIRECT OR EXCEEDED THE BOUNDED REDIRECT LIMIT.\n");
        else if (error == BrowserNetworkError.ProxyFailure)
            Append(destination, capacity, ref position, "THE CONFIGURED HTTP PROXY COULD NOT COMPLETE THE REQUEST. VERIFY CONFIG/BROWSER.CFG.\n");
        else if (error == BrowserNetworkError.ResponseTooLarge)
            Append(destination, capacity, ref position, "THE RESPONSE EXCEEDED THE BOUNDED BROWSER WORKING SET AND WAS REJECTED.\n");
        else
            Append(destination, capacity, ref position, "VERIFY DNS, ROUTING, FIREWALL POLICY, AND THE REMOTE SERVER.\n");
        Append(destination, capacity, ref position, "\nNETWORK STATE: ");
        Append(destination, capacity, ref position, NetworkStack.DhcpStateName);
        Append(destination, capacity, ref position, "  DRIVER: ");
        Append(destination, capacity, ref position, NetworkStack.DeviceName);
        destination[position] = 0;
        return position;
    }

    internal static bool SaveDownload(byte* url, int urlLength, byte* response, int responseLength)
    {
        byte* path = stackalloc byte[256];
        int pathLength; ulong bytes;
        return SaveDownload(url, urlLength, response, responseLength, path, 256, out pathLength, out bytes);
    }

    internal static bool SaveDownload(byte* url, int urlLength, byte* response, int responseLength,
        byte* savedPath, int savedPathCapacity, out int savedPathLength, out ulong savedBytes)
    {
        savedPathLength = 0;
        savedBytes = 0;
        if (url == null || urlLength <= 0 || response == null || responseLength <= 0 ||
            savedPath == null || savedPathCapacity <= 1 || Kernel.CurrentUserProfileIndex < 0) return false;
        int bodyOffset = PlatformText.FindHeaderEnd(response, responseLength);
        if (bodyOffset < 0 || bodyOffset >= responseLength) return false;
        int bodyLength = responseLength - bodyOffset;
        byte* directory = stackalloc byte[192];
        int directoryLength = UserProfileRuntime.BuildProfilePath(Kernel.CurrentUserProfileIndex,
            directory, 192, "DOWNLOADS");
        if (directoryLength <= 0) return false;
        StorageOperationResult created = StorageStack.CreateDirectory(directory, directoryLength);
        if (created != StorageOperationResult.Success && created != StorageOperationResult.DestinationExists)
            return false;

        byte* fileName = stackalloc byte[128];
        int fileNameLength = ExtractDownloadFileName(url, urlLength, response, responseLength,
            fileName, 128);
        if (fileNameLength <= 0) fileNameLength = Copy(fileName, 128, "DOWNLOAD.BIN");

        byte* finalPath = stackalloc byte[256];
        byte* candidateName = stackalloc byte[128];
        int candidateLength = fileNameLength;
        for (int index = 0; index < fileNameLength; index++) candidateName[index] = fileName[index];
        candidateName[candidateLength] = 0;
        int finalLength = 0;
        for (int attempt = 0; attempt < 100; attempt++)
        {
            finalLength = BuildDownloadPath(directory, directoryLength, candidateName, candidateLength,
                finalPath, 256);
            uint existingBytes, cluster; byte attributes;
            if (finalLength > 0 && !StorageStack.GetFileInfo(finalPath, finalLength,
                out existingBytes, out cluster, out attributes)) break;
            candidateLength = BuildCollisionName(fileName, fileNameLength, attempt + 1,
                candidateName, 128);
        }
        if (finalLength <= 0) return false;

        byte* partName = stackalloc byte[128];
        int partNameLength = candidateLength;
        for (int index = 0; index < candidateLength && index < 122; index++) partName[index] = candidateName[index];
        if (partNameLength > 122) partNameLength = 122;
        partName[partNameLength++] = (byte)'.';
        partName[partNameLength++] = (byte)'P';
        partName[partNameLength++] = (byte)'A';
        partName[partNameLength++] = (byte)'R';
        partName[partNameLength++] = (byte)'T';
        partName[partNameLength] = 0;
        byte* partPath = stackalloc byte[256];
        int partPathLength = BuildDownloadPath(directory, directoryLength, partName, partNameLength,
            partPath, 256);
        if (partPathLength <= 0) return false;
        StorageStack.DeletePath(partPath, partPathLength, false);
        StorageOperationResult write = StorageStack.CreateFile(partPath, partPathLength,
            response + bodyOffset, bodyLength, true);
        if (write != StorageOperationResult.Success) return false;
        StorageOperationResult commit = StorageStack.RenamePath(partPath, partPathLength,
            candidateName, candidateLength);
        if (commit != StorageOperationResult.Success)
        {
            StorageStack.DeletePath(partPath, partPathLength, false);
            return false;
        }
        savedPathLength = finalLength < savedPathCapacity - 1 ? finalLength : savedPathCapacity - 1;
        for (int index = 0; index < savedPathLength; index++) savedPath[index] = finalPath[index];
        savedPath[savedPathLength] = 0;
        savedBytes = (ulong)bodyLength;
        return true;
    }

    private static int ExtractDownloadFileName(byte* url, int urlLength, byte* response,
        int responseLength, byte* destination, int capacity)
    {
        byte* disposition = stackalloc byte[256];
        int dispositionLength = ReadHeaderValue(response, responseLength, "Content-Disposition",
            disposition, 256);
        if (dispositionLength > 0)
        {
            int marker = FindAsciiInsensitive(disposition, dispositionLength, "filename=");
            if (marker >= 0)
            {
                int cursor = marker + 9;
                byte quote = 0;
                if (cursor < dispositionLength &&
                    (disposition[cursor] == (byte)'\"' || disposition[cursor] == (byte)'\''))
                    quote = disposition[cursor++];
                int output = 0;
                while (cursor < dispositionLength && output < capacity - 1)
                {
                    byte value = disposition[cursor++];
                    if ((quote != 0 && value == quote) ||
                        (quote == 0 && (value == (byte)';' || value == (byte)' '))) break;
                    destination[output++] = SanitizeFileNameByte(value);
                }
                TrimFileName(destination, ref output);
                if (output > 0) { destination[output] = 0; return output; }
            }
        }
        int end = urlLength;
        for (int index = 0; index < urlLength; index++)
            if (url[index] == (byte)'?' || url[index] == (byte)'#') { end = index; break; }
        int start = end - 1;
        while (start >= 0 && url[start] != (byte)'/') start--;
        start++;
        int length = 0;
        for (int index = start; index < end && length < capacity - 1; index++)
            destination[length++] = SanitizeFileNameByte(url[index]);
        TrimFileName(destination, ref length);
        destination[length] = 0;
        return length;
    }

    private static int BuildDownloadPath(byte* directory, int directoryLength, byte* name,
        int nameLength, byte* destination, int capacity)
    {
        if (directory == null || name == null || destination == null || directoryLength <= 0 ||
            nameLength <= 0 || directoryLength + nameLength + 2 > capacity) return 0;
        int position = 0;
        for (int index = 0; index < directoryLength; index++) destination[position++] = directory[index];
        destination[position++] = (byte)'/';
        for (int index = 0; index < nameLength; index++) destination[position++] = name[index];
        destination[position] = 0;
        return position;
    }

    private static int BuildCollisionName(byte* original, int originalLength, int number,
        byte* destination, int capacity)
    {
        int extension = originalLength;
        for (int index = originalLength - 1; index > 0; index--)
            if (original[index] == (byte)'.') { extension = index; break; }
        int position = 0;
        int baseLimit = extension;
        if (baseLimit > capacity - 16) baseLimit = capacity - 16;
        for (int index = 0; index < baseLimit; index++) destination[position++] = original[index];
        destination[position++] = (byte)' ';
        destination[position++] = (byte)'(';
        byte* digits = stackalloc byte[12]; int digitCount = 0;
        uint value = (uint)number;
        do { digits[digitCount++] = (byte)('0' + value % 10); value /= 10; } while (value != 0 && digitCount < 10);
        for (int index = digitCount - 1; index >= 0; index--) destination[position++] = digits[index];
        destination[position++] = (byte)')';
        if (extension < originalLength)
            for (int index = extension; index < originalLength && position < capacity - 1; index++)
                destination[position++] = original[index];
        destination[position] = 0;
        return position;
    }

    private static int FindAsciiInsensitive(byte* value, int length, string search)
    {
        if (value == null || search == null || length <= 0) return -1;
        fixed (char* chars = search)
        {
            for (int start = 0; start + search.Length <= length; start++)
            {
                bool matches = true;
                for (int index = 0; index < search.Length; index++)
                {
                    byte left = value[start + index]; char right = chars[index];
                    if (left >= (byte)'A' && left <= (byte)'Z') left = (byte)(left + 32);
                    if (right >= 'A' && right <= 'Z') right = (char)(right + 32);
                    if (left != (byte)right) { matches = false; break; }
                }
                if (matches) return start;
            }
        }
        return -1;
    }

    private static byte SanitizeFileNameByte(byte value)
    {
        if (value < 0x20 || value == (byte)'/' || value == (byte)'\\' || value == (byte)':' ||
            value == (byte)'*' || value == (byte)'?' || value == (byte)'\"' || value == (byte)'<' ||
            value == (byte)'>' || value == (byte)'|') return (byte)'_';
        return value > 0x7E ? (byte)'_' : value;
    }

    private static void TrimFileName(byte* value, ref int length)
    {
        while (length > 0 && (value[length - 1] == (byte)' ' || value[length - 1] == (byte)'.')) length--;
        int start = 0;
        while (start < length && (value[start] == (byte)' ' || value[start] == (byte)'.')) start++;
        if (start > 0)
        {
            for (int index = start; index < length; index++) value[index - start] = value[index];
            length -= start;
        }
    }

    private static void LoadConfiguration()
    {
        byte* configPath = stackalloc byte[32];
        int configPathLength = Copy(configPath, 32, "CONFIG/BROWSER.CFG");
        byte* content = stackalloc byte[1024];
        int read;
        if (!StorageStack.ReadFile(configPath, configPathLength, content, 1024, out read) || read <= 0) return;
        s_proxyHostLength = ReadValue(content, read, "PROXY_HOST", s_proxyHost, HostCapacity);
        byte* port = stackalloc byte[8];
        int portLength = ReadValue(content, read, "PROXY_PORT", port, 8);
        uint parsed = 0;
        for (int index = 0; index < portLength; index++)
        {
            if (port[index] < (byte)'0' || port[index] > (byte)'9') { parsed = 0; break; }
            parsed = parsed * 10 + (uint)(port[index] - (byte)'0');
            if (parsed > 65535) { parsed = 0; break; }
        }
        s_proxyPort = (ushort)parsed;
        if (s_proxyHostLength == 0) s_proxyPort = 0;
    }

    private static int ReadValue(byte* content, int length, string key, byte* destination, int capacity)
    {
        fixed (char* keyChars = key)
        {
            int keyLength = key.Length;
            for (int index = 0; index + keyLength + 1 < length; index++)
            {
                bool lineStart = index == 0 || content[index - 1] == (byte)'\n' || content[index - 1] == (byte)'\r';
                if (!lineStart) continue;
                int matched = 0;
                while (matched < keyLength && content[index + matched] == (byte)keyChars[matched]) matched++;
                if (matched != keyLength || content[index + matched] != (byte)'=') continue;
                int cursor = index + matched + 1;
                int output = 0;
                while (cursor < length && content[cursor] != (byte)'\r' && content[cursor] != (byte)'\n' && output < capacity - 1)
                    destination[output++] = content[cursor++];
                destination[output] = 0;
                return output;
            }
        }
        if (capacity > 0) destination[0] = 0;
        return 0;
    }

    private static void AppendSigned(byte* destination, int capacity, ref int position, int value)
    {
        if (value < 0)
        {
            if (position < capacity - 1) destination[position++] = (byte)'-';
            uint magnitude = value == int.MinValue ? 2147483648U : (uint)(-value);
            AppendUnsigned(destination, capacity, ref position, magnitude);
            return;
        }
        AppendUnsigned(destination, capacity, ref position, (uint)value);
    }

    private static void AppendUnsigned64(byte* destination, int capacity, ref int position, ulong value)
    {
        byte* reverse = stackalloc byte[20];
        int count = 0;
        if (value == 0) reverse[count++] = (byte)'0';
        while (value != 0 && count < 20)
        {
            reverse[count++] = (byte)('0' + value % 10UL);
            value /= 10UL;
        }
        while (count > 0 && position < capacity - 1) destination[position++] = reverse[--count];
        destination[position] = 0;
    }

    private static void AppendUnsigned(byte* destination, int capacity, ref int position, uint value)
    {
        byte* reverse = stackalloc byte[10];
        int count = 0;
        if (value == 0) reverse[count++] = (byte)'0';
        while (value != 0 && count < 10)
        {
            reverse[count++] = (byte)('0' + value % 10);
            value /= 10;
        }
        while (count > 0 && position < capacity - 1) destination[position++] = reverse[--count];
        destination[position] = 0;
    }

    private static string ErrorName(BrowserNetworkError error) => error switch
    {
        BrowserNetworkError.InvalidUrl => "INVALID URL",
        BrowserNetworkError.AdapterUnavailable => "NETWORK ADAPTER UNAVAILABLE",
        BrowserNetworkError.LinkDown => "NETWORK LINK DOWN",
        BrowserNetworkError.AddressUnavailable => "IP ADDRESS UNAVAILABLE",
        BrowserNetworkError.DnsFailure => "DNS RESOLUTION FAILED",
        BrowserNetworkError.TcpFailure => "TCP CONNECTION FAILED",
        BrowserNetworkError.HttpFailure => "HTTP REQUEST FAILED",
        BrowserNetworkError.TlsProviderUnavailable => "TLS PROVIDER UNAVAILABLE",
        BrowserNetworkError.TlsValidationFailure => "TLS VALIDATION FAILED",
        BrowserNetworkError.ProxyFailure => "HTTP PROXY FAILED",
        BrowserNetworkError.StorageFailure => "STORAGE FAILURE",
        BrowserNetworkError.ResponseTooLarge => "RESPONSE TOO LARGE",
        BrowserNetworkError.InsecureRedirectBlocked => "INSECURE REDIRECT BLOCKED",
        BrowserNetworkError.RedirectFailure => "REDIRECT FAILED",
        _ => "UNKNOWN NETWORK FAILURE"
    };

    private static int Copy(byte* destination, int capacity, string value)
    {
        int position = 0;
        Append(destination, capacity, ref position, value);
        return position;
    }

    private static void Append(byte* destination, int capacity, ref int position, string value)
    {
        fixed (char* characters = value)
        {
            for (int index = 0; index < value.Length && position < capacity - 1; index++)
                destination[position++] = (byte)characters[index];
        }
        if (position < capacity) destination[position] = 0;
    }
}
