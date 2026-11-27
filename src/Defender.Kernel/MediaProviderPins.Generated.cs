// DefenderOS media-provider pin revision: provider-preseed-23d6-v1
internal static unsafe class MediaProviderPinsGenerated
{
    internal static readonly bool AvProviderConfigured = true;
    internal const bool ProductionCdmConfigured = false;

    internal static void CopyAvProviderSha256(byte* destination)
    {
        byte* value = stackalloc byte[32]
        {
        0x23,0xd6,0xd9,0x1e,0x0d,0xf2,0x68,0x99,
        0xc8,0x4c,0xec,0x8f,0xc0,0xb0,0xa6,0xd1,
        0x58,0x88,0x34,0xd0,0x7e,0x5b,0x4a,0xe3,
        0x9e,0x9f,0x29,0x0a,0xb9,0xf2,0x40,0x5c
        };
        for (int index = 0; index < 32; index++) destination[index] = value[index];
    }

    internal static void CopyProductionCdmSha256(byte* destination)
    {
        for (int index = 0; index < 32; index++) destination[index] = 0;
    }
}
