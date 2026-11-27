using System.Runtime.InteropServices;

[StructLayout(LayoutKind.Sequential, Pack = 1)]
internal unsafe struct DefenderLegacyBootHandoff
{
    internal const uint SignatureValue = 0x36344244; // DB46
    internal uint Signature;
    internal ushort Version;
    internal ushort Size;
    internal byte BiosDrive;
    internal byte BootMode;
    internal ushort Reserved0;
    internal ulong MemoryMapAddress;
    internal uint MemoryMapEntryCount;
    internal uint MemoryMapEntrySize;
    internal ulong RsdpAddress;
    internal ulong SmbiosAddress;
    internal ulong FramebufferAddress;
    internal uint FramebufferWidth;
    internal uint FramebufferHeight;
    internal uint FramebufferPitch;
    internal uint FramebufferFormat;
    internal fixed byte KernelSha256[32];
}
