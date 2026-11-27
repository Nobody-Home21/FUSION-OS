// Physical EFI LoaderData source pointers from BootInfo ABI v13. The kernel
// checks hashes, ELF identity, and PEM chain inventory before TLS becomes ready.
internal static unsafe class FusionBootTlsAssets
{
    private static ulong s_provider;
    private static uint s_providerBytes;
    private static ulong s_roots;
    private static uint s_rootBytes;

    internal static bool Available => s_provider != 0 && s_roots != 0;
    internal static bool ProviderAvailable => s_provider != 0;
    internal static bool RootsAvailable => s_roots != 0;

    internal static void Initialize(BootInfo* info)
    {
        s_provider = 0;
        s_providerBytes = 0;
        s_roots = 0;
        s_rootBytes = 0;
        if (info == null || info->TlsImageAddress == 0 || info->TlsRootsAddress == 0 ||
            info->TlsImageBytes < 128 || info->TlsImageBytes > 16U * 1024 * 1024 ||
            info->TlsRootsBytes < 128 || info->TlsRootsBytes > 512U * 1024 ||
            info->TlsImageAddress > ulong.MaxValue - info->TlsImageBytes ||
            info->TlsRootsAddress > ulong.MaxValue - info->TlsRootsBytes) return;
        s_provider = info->TlsImageAddress;
        s_providerBytes = info->TlsImageBytes;
        s_roots = info->TlsRootsAddress;
        s_rootBytes = info->TlsRootsBytes;
    }

    internal static byte* Provider(out int length)
    {
        length = (int)s_providerBytes;
        return (byte*)s_provider;
    }

    internal static byte* Roots(out int length)
    {
        length = (int)s_rootBytes;
        return (byte*)s_roots;
    }
}
