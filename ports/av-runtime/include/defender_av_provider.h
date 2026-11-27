#ifndef DEFENDER_AV_PROVIDER_H
#define DEFENDER_AV_PROVIDER_H

#include <stdint.h>

#define DEFENDER_AV_ABI 1U
#define DEFENDER_AV_REQUEST_MAGIC 0x36525641U
#define DEFENDER_AV_RESULT_MAGIC  0x36535641U
#define DEFENDER_AV_CONTROL_ADDRESS 0x0000008006000000ULL
#define DEFENDER_AV_INPUT_ADDRESS   0x0000008006200000ULL
#define DEFENDER_AV_OUTPUT_ADDRESS  0x0000008006a00000ULL
#define DEFENDER_AV_CONTROL_BYTES   (16U * 1024U)
#define DEFENDER_AV_INPUT_BYTES     (8U * 1024U * 1024U)
#define DEFENDER_AV_OUTPUT_BYTES    (16U * 1024U * 1024U)

#define DEFENDER_AV_OPERATION_PROBE       1U
#define DEFENDER_AV_OPERATION_AUDIO       2U
#define DEFENDER_AV_OPERATION_VIDEO_FRAME 3U

#define DEFENDER_AV_MEDIA_UNKNOWN 0U
#define DEFENDER_AV_MEDIA_AUDIO   1U
#define DEFENDER_AV_MEDIA_VIDEO   2U

#define DEFENDER_CODEC_UNKNOWN 0U
#define DEFENDER_CODEC_PCM     6U
#define DEFENDER_CODEC_VORBIS  7U
#define DEFENDER_CODEC_VP8     8U
#define DEFENDER_CODEC_VP9     9U
#define DEFENDER_CODEC_H264    10U
#define DEFENDER_CODEC_AAC     11U

struct defender_av_request {
    uint32_t magic;
    uint32_t abi_version;
    uint32_t operation;
    uint32_t flags;
    uint32_t input_length;
    uint32_t output_capacity;
    uint32_t codec_hint;
    uint32_t stream_index;
    uint64_t target_time_microseconds;
    uint32_t maximum_width;
    uint32_t maximum_height;
    uint32_t maximum_channels;
    uint32_t maximum_sample_rate;
    uint32_t reserved[8];
};

struct defender_av_result {
    uint32_t magic;
    uint32_t abi_version;
    int32_t status;
    uint32_t media_kind;
    uint32_t codec;
    uint32_t output_length;
    uint32_t width;
    uint32_t height;
    uint32_t stride;
    uint32_t pixel_format;
    uint32_t sample_rate;
    uint32_t channels;
    uint32_t bits_per_sample;
    uint64_t duration_microseconds;
    uint64_t presentation_time_microseconds;
    uint32_t key_frame;
    uint32_t end_of_stream;
    uint32_t reserved[8];
};

#endif
