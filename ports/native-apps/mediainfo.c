#include "dos_runtime.h"

static const char *container_name(uint8_t container)
{
    switch (container)
    {
        case 1: return "BMP"; case 2: return "PNG"; case 3: return "JPEG";
        case 4: return "GIF"; case 5: return "WebP"; case 6: return "WAV";
        case 7: return "MP3"; case 8: return "Ogg"; case 9: return "WebM";
        case 10: return "MP4"; default: return "unknown";
    }
}

int main(int argc, char **argv)
{
    struct dos_media_file_info info;
    long result;
    if (argc != 2) { dos_print_error("usage: mediainfo FILE\n"); return 2; }
    result = dos_platform_call(DOS_PLATFORM_MEDIA_INSPECT,
        (unsigned long)argv[1], dos_strlen(argv[1]), (unsigned long)&info, sizeof(info), 0, 0);
    if (result < 0) { dos_print_error("mediainfo: unsupported, inaccessible, or malformed media\n"); return 1; }
    dos_print("Container: "); dos_print(container_name(info.container)); dos_print("\nSize: ");
    dos_print_u64(info.file_size); dos_print(" bytes\n");
    if (info.width != 0 || info.height != 0)
    {
        dos_print("Dimensions: "); dos_print_u64(info.width); dos_print("x"); dos_print_u64(info.height); dos_print("\n");
    }
    if (info.sample_rate != 0)
    {
        dos_print("Audio: "); dos_print_u64(info.sample_rate); dos_print(" Hz, ");
        dos_print_u64(info.channels); dos_print(" channel(s), "); dos_print_u64(info.bits_per_sample); dos_print(" bit\n");
    }
    dos_print("Decoder: "); dos_print(info.decoder_ready ? "ready\n" : "provider required\n");
    dos_print("Playback: "); dos_print(info.playback_ready ? "ready\n" : "not available\n");
    dos_print("Browser: "); dos_print(info.browser_ready ? "ready\n" : "provider required\n");
    return 0;
}
