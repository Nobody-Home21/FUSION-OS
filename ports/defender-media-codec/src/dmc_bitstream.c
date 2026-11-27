#include "dmc_codec.h"

static uint32_t be32(const uint8_t *p)
{
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
        ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}

static int type_is(const uint8_t *p, const char *v)
{
    return p[0] == (uint8_t)v[0] && p[1] == (uint8_t)v[1] &&
        p[2] == (uint8_t)v[2] && p[3] == (uint8_t)v[3];
}

int dmc_validate_mp4(const uint8_t *data, size_t length, struct dmc_mp4_summary *summary)
{
    size_t offset = 0;
    struct dmc_mp4_summary local = {0,0,0,0};
    if (!data || !summary || length < 8) return DMC_INVALID;
    while (offset + 8 <= length && local.box_count < 4096) {
        uint64_t size = be32(data + offset);
        size_t header = 8;
        if (size == 1) {
            if (offset + 16 > length) return DMC_TRUNCATED;
            size = ((uint64_t)be32(data + offset + 8) << 32) | be32(data + offset + 12);
            header = 16;
        } else if (size == 0) {
            size = length - offset;
        }
        if (size < header || size > (uint64_t)(length - offset)) return DMC_TRUNCATED;
        if (type_is(data + offset + 4, "ftyp")) local.has_ftyp = 1;
        else if (type_is(data + offset + 4, "moov")) local.has_moov = 1;
        else if (type_is(data + offset + 4, "mdat")) local.has_mdat = 1;
        local.box_count++;
        offset += (size_t)size;
    }
    if (offset != length || !local.has_ftyp || !local.has_moov) return DMC_INVALID;
    *summary = local;
    return DMC_OK;
}

static size_t start_code(const uint8_t *data, size_t length, size_t at)
{
    size_t i;
    for (i = at; i + 3 < length; i++) {
        if (data[i] == 0 && data[i + 1] == 0 && data[i + 2] == 1) return i;
        if (i + 4 < length && data[i] == 0 && data[i + 1] == 0 &&
            data[i + 2] == 0 && data[i + 3] == 1) return i;
    }
    return length;
}

int dmc_validate_h264_annex_b(const uint8_t *data, size_t length, struct dmc_h264_summary *summary)
{
    size_t offset;
    struct dmc_h264_summary local = {0,0,0,0};
    if (!data || !summary || length < 5) return DMC_INVALID;
    offset = start_code(data, length, 0);
    if (offset == length) return DMC_INVALID;
    while (offset < length && local.nal_count < 65536) {
        size_t header = offset + 3;
        if (offset + 3 < length && data[offset + 2] == 0 && data[offset + 3] == 1)
            header = offset + 4;
        if (header >= length) return DMC_TRUNCATED;
        if ((data[header] & 0x80U) != 0) return DMC_INVALID;
        switch (data[header] & 0x1FU) {
            case 5: local.has_idr = 1; break;
            case 7: local.has_sps = 1; break;
            case 8: local.has_pps = 1; break;
            case 1: case 6: case 9: break;
            default: break;
        }
        local.nal_count++;
        offset = start_code(data, length, header + 1);
    }
    if (!local.has_sps || !local.has_pps) return DMC_INVALID;
    *summary = local;
    return DMC_OK;
}

int dmc_validate_aac_adts(const uint8_t *data, size_t length, struct dmc_aac_summary *summary)
{
    size_t offset = 0;
    struct dmc_aac_summary local = {0,0,0};
    if (!data || !summary || length < 7) return DMC_INVALID;
    while (offset + 7 <= length && local.frame_count < 65536) {
        uint32_t frame_length;
        uint32_t protection_absent;
        if (data[offset] != 0xFF || (data[offset + 1] & 0xF6U) != 0xF0U) return DMC_INVALID;
        protection_absent = data[offset + 1] & 1U;
        local.sample_rate_index = (data[offset + 2] >> 2) & 0x0FU;
        if (local.sample_rate_index == 0x0FU) return DMC_UNSUPPORTED;
        local.channel_configuration = ((uint32_t)(data[offset + 2] & 1U) << 2) |
            ((uint32_t)data[offset + 3] >> 6);
        frame_length = ((uint32_t)(data[offset + 3] & 3U) << 11) |
            ((uint32_t)data[offset + 4] << 3) | ((uint32_t)data[offset + 5] >> 5);
        if (frame_length < (protection_absent ? 7U : 9U) || frame_length > length - offset)
            return DMC_TRUNCATED;
        local.frame_count++;
        offset += frame_length;
    }
    if (offset != length || local.frame_count == 0) return DMC_INVALID;
    *summary = local;
    return DMC_OK;
}
