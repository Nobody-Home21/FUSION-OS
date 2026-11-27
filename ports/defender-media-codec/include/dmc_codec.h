#ifndef DEFENDER_MEDIA_CODEC_H
#define DEFENDER_MEDIA_CODEC_H
#include <stddef.h>
#include <stdint.h>

enum dmc_result {
    DMC_OK = 0,
    DMC_INVALID = -1,
    DMC_TRUNCATED = -2,
    DMC_UNSUPPORTED = -3
};

struct dmc_mp4_summary {
    uint32_t box_count;
    uint32_t has_ftyp;
    uint32_t has_moov;
    uint32_t has_mdat;
};

struct dmc_h264_summary {
    uint32_t nal_count;
    uint32_t has_sps;
    uint32_t has_pps;
    uint32_t has_idr;
};

struct dmc_aac_summary {
    uint32_t frame_count;
    uint32_t sample_rate_index;
    uint32_t channel_configuration;
};

int dmc_validate_mp4(const uint8_t *data, size_t length, struct dmc_mp4_summary *summary);
int dmc_validate_h264_annex_b(const uint8_t *data, size_t length, struct dmc_h264_summary *summary);
int dmc_validate_aac_adts(const uint8_t *data, size_t length, struct dmc_aac_summary *summary);
#endif
