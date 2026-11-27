internal static unsafe class MediaProviderPins
{
    internal const string AvProviderPath = "SYSTEM/CODECS/AVCODEC.ELF";
    internal const string ProductionCdmPath = "SYSTEM/CODECS/CDM.ELF";

    // The release deliberately ships no unreviewed A/V decoder or production CDM.
    // Build-AvRuntime.sh generates MediaProviderPins.Generated.cs only after a
    // caller-supplied FFmpeg tree has been built with the DefenderOS allowlist.
    internal static bool TryGetAvProviderSha256(byte* destination)
    {
        if (destination == null || !MediaProviderPinsGenerated.AvProviderConfigured) return false;
        MediaProviderPinsGenerated.CopyAvProviderSha256(destination);
        return true;
    }

    internal static bool TryGetProductionCdmSha256(byte* destination)
    {
        if (destination == null || !MediaProviderPinsGenerated.ProductionCdmConfigured) return false;
        MediaProviderPinsGenerated.CopyProductionCdmSha256(destination);
        return true;
    }
}
