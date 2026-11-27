using System;

// Minimal, privacy-aware guest support export. This does not substitute for
// SMART, secure boot attestation, signed update verification or driver tests.
internal static unsafe class SystemHealthReport
{
    private const int Capacity = 4096;

    internal static bool Export()
    {
        if (!StorageStack.IsMounted) return false;
        byte* report = stackalloc byte[Capacity];
        int length = 0;
        Append(report, ref length, "FUSION OS SUPPORT REPORT\n");
        Append(report, ref length, "Version: 0.62.0 (development)\n");
        Append(report, ref length, "Kernel: NativeAOT x86-64\n");
        AppendFlag(report, ref length, "FAT32 mounted: ", StorageStack.IsMounted);
        AppendFlag(report, ref length, "Driver service ready: ", DefenderDriverService.Ready);
        AppendNumber(report, ref length, "Discovered devices: ", (ulong)DefenderDriverService.DeviceCount);
        AppendNumber(report, ref length, "Registered drivers: ", (ulong)DefenderDriverService.DriverCount);
        AppendNumber(report, ref length, "Driver catalog generation: ", DefenderDriverService.Generation);
        int unhealthy = 0, rejected = 0, disabled = 0;
        DefenderDeviceSnapshot* device = stackalloc DefenderDeviceSnapshot[1];
        for (int i = 0; i < DefenderDriverService.DeviceCount; i++)
        {
            if (!DefenderDriverService.GetSnapshot(i, device)) continue;
            if (device->Problem != DefenderDeviceProblemCode.None &&
                device->Problem != DefenderDeviceProblemCode.Standby) unhealthy++;
            if (device->Trust == DefenderDriverTrust.Rejected) rejected++;
            if (device->Enabled == 0) disabled++;
        }
        AppendNumber(report, ref length, "Devices with reported problem: ", (ulong)unhealthy);
        AppendNumber(report, ref length, "Rejected driver devices: ", (ulong)rejected);
        AppendNumber(report, ref length, "Disabled devices: ", (ulong)disabled);
        AppendNumber(report, ref length, "USB controllers: ", (ulong)UsbManager.ControllerCount);
        AppendNumber(report, ref length, "PCI devices: ", (ulong)HardwareAbstractionLayer.PciDeviceCount);
        AppendNumber(report, ref length, "Firewall rules: ", (ulong)NetworkPolicyEngine.FirewallRuleCount);
        AppendNumber(report, ref length, "Firewall accepted packets: ", NetworkPolicyEngine.AcceptedPackets);
        AppendNumber(report, ref length, "Firewall dropped packets: ", NetworkPolicyEngine.DroppedPackets);
        AppendFlag(report, ref length, "IPv4 forwarding: ", NetworkPolicyEngine.Ipv4ForwardingEnabled);
        AppendFlag(report, ref length, "IPv6 forwarding: ", NetworkPolicyEngine.Ipv6ForwardingEnabled);
        AppendFlag(report, ref length, "Secure entropy ready: ", CryptographicEntropy.Ready);
        AppendFlag(report, ref length, "Secure update initialized: ", SecureUpdateManager.Initialized);
        AppendFlag(report, ref length, "Update transport TLS ready: ", SecureUpdateManager.TlsAvailable);
        AppendFlag(report, ref length, "Public-key update verifier ready: ", SecureUpdateManager.AsymmetricVerifierAvailable);
        Append(report, ref length, "Package DPK2 authentication: HMAC shared-secret (not public-key signed)\n");
        Append(report, ref length, "Device storage SMART: not yet supported\n");
        Append(report, ref length, "Boot-chain attestation: not yet supported\n");
        AppendFlag(report, ref length, "Persistent file-job audit journal: ", FileJobJournal.Ready);
        AppendFlag(report, ref length, "File-job journal device flush supported: ", FileJobJournal.CrashFlushSupported);
        AppendNumber(report, ref length, "Previously interrupted transfers requiring manual review: ", FileJobJournal.InterruptedFromPreviousBoot);
        AppendNumber(report, ref length, "Invalid transfer-journal records: ", FileJobJournal.CorruptRecords);
        Append(report, ref length, "Interrupted transfers are NOT automatically deleted or replayed.\n");
        AppendNumber(report, ref length, "Filesystem transfer completion generation: ", FileOperationsService.CompletionGeneration);
        uint last = FileOperationsService.LatestId;
        if (FileOperationsService.Get(last, out FileJobSnapshot job))
        {
            AppendNumber(report, ref length, "Latest transfer ID: ", job.Id);
            AppendNumber(report, ref length, "Latest transfer state code: ", (ulong)job.State);
            AppendNumber(report, ref length, "Latest transfer bytes done: ", job.BytesDone);
            AppendNumber(report, ref length, "Latest transfer bytes total: ", job.BytesTotal);
        }
        Append(report, ref length, "Report scope: basic status only; no user credentials or personal file names\n");
        byte* path = stackalloc byte[16];
        int pathLength = 0;
        // Root support.txt uses a fixed 8.3-safe basename on FAT32.
        for (int i = 0; i < 11; i++) path[pathLength++] = (byte)"SUPPORT.TXT"[i];
        return StorageStack.CreateFile(path, pathLength, report, length, true) == StorageOperationResult.Success;
    }

    private static void AppendFlag(byte* data, ref int length, string label, bool on)
    {
        Append(data, ref length, label);
        Append(data, ref length, on ? "YES\n" : "NO\n");
    }

    private static void AppendNumber(byte* data, ref int length, string label, ulong number)
    {
        Append(data, ref length, label);
        byte* digits = stackalloc byte[24];
        int count = 0;
        do { digits[count++] = (byte)('0' + number % 10); number /= 10; }
        while (number != 0 && count < 24);
        while (count > 0 && length < Capacity - 2) data[length++] = digits[--count];
        if (length < Capacity - 1) data[length++] = (byte)'\n';
    }

    private static int Append(byte* data, ref int length, string text)
    {
        if (text == null) return length;
        for (int i = 0; i < text.Length && length < Capacity - 1; i++)
        {
            char current = text[i];
            data[length++] = current < 128 ? (byte)current : (byte)'?';
        }
        return length;
    }
}
