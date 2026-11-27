#include "dos_runtime.h"

static void print_flag(const char *name, uint32_t value)
{
    dos_print(name);
    dos_print(value ? "ready\n" : "provider required\n");
}

int main(int argc, char **argv)
{
    struct dos_media_platform_status status;
    struct dos_identity_status identity;
    long result;
    (void)argc; (void)argv;
    result = dos_platform_call(DOS_PLATFORM_MEDIA_PLATFORM,
        (unsigned long)&status, sizeof(status), 0, 0, 0, 0);
    if (result < 0) { dos_print_error("media-status: v2 query failed\n"); return 1; }
    dos_print("media platform ABI "); dos_print_u64(status.abi_version); dos_print("\n");
    print_flag("BMP: ", status.builtin_bmp);
    print_flag("PNG: ", status.png_provider);
    print_flag("JPEG: ", status.jpeg_provider);
    print_flag("GIF: ", status.gif_provider);
    print_flag("WebP: ", status.webp_provider);
    print_flag("WAV PCM decoder: ", status.wav_pcm_decoder);
    print_flag("Ogg/Vorbis: ", status.ogg_vorbis_provider);
    print_flag("WebM VP8: ", status.webm_vp8_provider);
    print_flag("WebM VP9: ", status.webm_vp9_provider);
    print_flag("audio output: ", status.audio_output_provider);
    print_flag("video presenter: ", status.video_presenter_provider);
    print_flag("MSE status: ", status.media_source_extensions);
    print_flag("EME status: ", status.encrypted_media_extensions);
    print_flag("Clear Key key system: ", status.clear_key_test_system);
    print_flag("production CDM: ", status.production_cdm);
    print_flag("HTTPS media fetch: ", status.https_media_fetch);
    print_flag("Chromium media bridge: ", status.chromium_pipeline_bridge);
    print_flag("sandboxed FFmpeg policy: ", status.sandboxed_ffmpeg_policy);
    print_flag("Defender AVC/AAC adapter: ", status.defender_avc_aac_adapter);
    dos_print("maximum MSE bytes: "); dos_print_u64(status.maximum_mse_bytes); dos_print("\n");
    result = dos_platform_call(DOS_PLATFORM_IDENTITY,
        (unsigned long)&identity, sizeof(identity), 0, 0, 0, 0);
    if (result >= 0) {
        dos_print("uid="); dos_print_u64(identity.real_uid);
        dos_print(" euid="); dos_print_u64(identity.effective_uid);
        dos_print(" gid="); dos_print_u64(identity.real_gid);
        dos_print(" no_new_privileges="); dos_print_u64(identity.no_new_privileges);
        dos_print("\n");
    }
    return 0;
}
