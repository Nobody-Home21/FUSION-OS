internal static unsafe class DefenderMacApplicationRuntime
{
    internal static bool InspectBundle(byte* bundlePath, int bundlePathLength,
        out DefenderMacBundleMetadata metadata, out DefenderMachOImageInfo image)
    {
        metadata = default; image = default;
        uint size, cluster; byte attributes;
        if (bundlePath == null || bundlePathLength <= 0 ||
            !StorageStack.GetFileInfo(bundlePath, bundlePathLength, out size, out cluster, out attributes) ||
            (attributes & 0x10) == 0 || !DefenderPropertyListRuntime.ReadBundleMetadata(bundlePath, bundlePathLength, out metadata)) return false;
        byte* executablePath = stackalloc byte[768];
        int executableLength;
        fixed (byte* executable = metadata.Executable)
            executableLength = BuildExecutablePath(bundlePath, bundlePathLength, executable, executablePath, 768);
        if (executableLength <= 0) return false;
        return DefenderMachORuntime.Inspect(executablePath, executableLength, out image) == DefenderMachOResult.Success && image.IsExecutable != 0;
    }

    internal static DefenderMachOResult LaunchBundle(byte* bundlePath, int bundlePathLength,
        byte* arguments, int argumentLength, uint ownerProcessId)
    {
        DefenderMacBundleMetadata metadata; DefenderMachOImageInfo image;
        if (!InspectBundle(bundlePath, bundlePathLength, out metadata, out image)) return DefenderMachOResult.InvalidImage;
        if (image.IsEncrypted != 0) return DefenderMachOResult.EncryptedImage;
        byte* executablePath = stackalloc byte[768]; int executableLength;
        byte* executable = metadata.Executable;
        executableLength = BuildExecutablePath(bundlePath, bundlePathLength, executable, executablePath, 768);
        if (image.HasCodeSignature != 0)
        {
            byte* signatureResult = stackalloc byte[64]; bool signatureHandled;
            int verified = DefenderMacRuntimeProviderV1.VerifyCodeSignature(executablePath, executableLength,
                signatureResult, 64, out signatureHandled);
            if (!signatureHandled) return DefenderMachOResult.ProviderUnavailable;
            if (verified < 0) return DefenderMachOResult.PolicyRejected;
        }
        DefenderMacRuntimeCapabilityV1 capabilities = DefenderMacRuntimeCapabilityV1.MachO |
            DefenderMacRuntimeCapabilityV1.Dyld | DefenderMacRuntimeCapabilityV1.DarwinBsd |
            DefenderMacRuntimeCapabilityV1.LibSystem | DefenderMacRuntimeCapabilityV1.MachIpc |
            DefenderMacRuntimeCapabilityV1.ObjectiveC | DefenderMacRuntimeCapabilityV1.CoreFoundation |
            DefenderMacRuntimeCapabilityV1.Foundation | DefenderMacRuntimeCapabilityV1.AppKit |
            DefenderMacRuntimeCapabilityV1.Cocoa | DefenderMacRuntimeCapabilityV1.CoreGraphics |
            DefenderMacRuntimeCapabilityV1.CoreText | DefenderMacRuntimeCapabilityV1.QuartzCore;
        if (image.Architecture == DefenderMachOArchitecture.X86_64) capabilities |= DefenderMacRuntimeCapabilityV1.X86_64;
        else if (image.Architecture == DefenderMachOArchitecture.Arm64) capabilities |= DefenderMacRuntimeCapabilityV1.Arm64;
        else if (image.Architecture == DefenderMachOArchitecture.Arm64e) capabilities |= DefenderMacRuntimeCapabilityV1.Arm64e;
        else capabilities |= DefenderMacRuntimeCapabilityV1.RosettaTranslation;
        if (metadata.UsesSwift != 0 || image.UsesSwift != 0) capabilities |= DefenderMacRuntimeCapabilityV1.SwiftRuntime;
        if (image.UsesMetal != 0) capabilities |= DefenderMacRuntimeCapabilityV1.Metal;
        if (image.UsesOpenGl != 0) capabilities |= DefenderMacRuntimeCapabilityV1.OpenGl;
        if (image.UsesAudio != 0) capabilities |= DefenderMacRuntimeCapabilityV1.AudioToolbox | DefenderMacRuntimeCapabilityV1.CoreAudio;
        bool handled;
        DefenderCompatibilityLaunchResult result = DefenderMacRuntimeProviderV1.LaunchBundle(bundlePath, bundlePathLength,
            executablePath, executableLength, arguments, argumentLength, ownerProcessId, capabilities, out handled);
        if (!handled) return DefenderMachOResult.ProviderUnavailable;
        return result == DefenderCompatibilityLaunchResult.Success ? DefenderMachOResult.Success : DefenderMachOResult.LaunchFailed;
    }

    private static int BuildExecutablePath(byte* bundle, int bundleLength, byte* executable,
        byte* output, int capacity)
    {
        const string middle = "Contents/MacOS/";
        if (bundle == null || executable == null || output == null || bundleLength <= 0 || capacity <= 0) return 0;
        // CFBundleExecutable is a filename, not a path. Treat metadata from
        // untrusted bundles as hostile; do not permit escaping Contents/MacOS.
        int executableLength = 0;
        while (executableLength < 256 && executable[executableLength] != 0)
        {
            byte c = executable[executableLength];
            if (c < 0x20 || c == 0x7F || c == (byte)'/' || c == (byte)'\\' ||
                c == (byte)':') return 0;
            executableLength++;
        }
        if (executableLength == 256 || executableLength == 0 ||
            (executableLength == 1 && executable[0] == (byte)'.') ||
            (executableLength == 2 && executable[0] == (byte)'.' && executable[1] == (byte)'.') ||
            bundleLength + middle.Length + executableLength + 2 > capacity) return 0;
        int position=0; for(;position<bundleLength;position++) output[position]=bundle[position];
        if(output[position-1]!=(byte)'/') output[position++]=(byte)'/';
        for(int i=0;i<middle.Length;i++) output[position++]=(byte)middle[i];
        for(int i=0;i<executableLength;i++) output[position++]=executable[i]; output[position]=0; return position;
    }
}
