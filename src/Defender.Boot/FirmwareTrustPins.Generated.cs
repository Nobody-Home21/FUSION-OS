internal static unsafe class FirmwareTrustPinsGenerated
{
    internal static readonly bool EarlyMicrocodeRootConfigured = false;

    internal static void CopyEarlyMicrocodeRootSha256(byte* destination)
    {
        for (int index = 0; index < 32; index++) destination[index] = 0;
    }
}
