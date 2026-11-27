#ifndef DEFENDER_MEDIA_PROVIDER_H
#define DEFENDER_MEDIA_PROVIDER_H

#include <stdint.h>

#define DEFENDER_MEDIA_PROVIDER_ABI 3U
#define DEFENDER_MEDIA_REQUEST_MAGIC 0x444D5236U /* DMR6 */
#define DEFENDER_MEDIA_RESULT_MAGIC 0x444D5336U /* DMS6 */
#define DEFENDER_MEDIA_INPUT_ADDRESS 0x0000008002000000ULL
#define DEFENDER_MEDIA_OUTPUT_ADDRESS 0x0000008002400000ULL
#define DEFENDER_MEDIA_CONTROL_ADDRESS 0x0000008003400000ULL
#define DEFENDER_MEDIA_MAX_INPUT (4U * 1024U * 1024U)
#define DEFENDER_MEDIA_MAX_OUTPUT (16U * 1024U * 1024U)
#define DEFENDER_MEDIA_TLS_ADDRESS 0x0000008003402000ULL
#define DEFENDER_MEDIA_MAX_DIMENSION 2048U

enum defender_media_operation {
    DEFENDER_MEDIA_DECODE_IMAGE = 1,
    DEFENDER_MEDIA_INSPECT_IMAGE = 2
};

enum defender_media_codec_id {
    DEFENDER_CODEC_AUTO = 0,
    DEFENDER_CODEC_BMP = 1,
    DEFENDER_CODEC_PNG = 2,
    DEFENDER_CODEC_JPEG = 3,
    DEFENDER_CODEC_GIF = 4,
    DEFENDER_CODEC_WEBP = 5
};

enum defender_media_provider_status {
    DEFENDER_MEDIA_OK = 0,
    DEFENDER_MEDIA_BAD_REQUEST = 1,
    DEFENDER_MEDIA_UNSUPPORTED = 2,
    DEFENDER_MEDIA_MALFORMED = 3,
    DEFENDER_MEDIA_LIMIT = 4,
    DEFENDER_MEDIA_NO_MEMORY = 5,
    DEFENDER_MEDIA_INTERNAL = 6
};

struct defender_media_provider_request {
    uint32_t magic;
    uint32_t abi_version;
    uint32_t operation;
    uint32_t codec;
    uint32_t input_length;
    uint32_t output_capacity;
    uint32_t maximum_width;
    uint32_t maximum_height;
    uint32_t flags;
    uint32_t reserved[7];
};

struct defender_media_provider_result {
    uint32_t magic;
    uint32_t abi_version;
    uint32_t status;
    uint32_t codec;
    uint32_t width;
    uint32_t height;
    uint32_t stride;
    uint32_t frame_count;
    uint32_t output_length;
    uint32_t duration_milliseconds;
    uint32_t has_alpha;
    uint32_t reserved[5];
};

#endif
