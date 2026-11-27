#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <png.h>
#include <jpeglib.h>
#include <webp/decode.h>
#include "dos_runtime.h"
#include "defender_media_provider.h"

struct defender_jpeg_error {
    struct jpeg_error_mgr base;
};

static void jpeg_failure(j_common_ptr context)
{
    (void)context;
    dos_call1(DOS_SYS_EXIT_GROUP, 73);
    for (;;) { }
}

static uint16_t read16le(const uint8_t *value)
{
    return (uint16_t)(value[0] | ((uint16_t)value[1] << 8));
}

static uint32_t read32le(const uint8_t *value)
{
    return (uint32_t)value[0] | ((uint32_t)value[1] << 8) |
        ((uint32_t)value[2] << 16) | ((uint32_t)value[3] << 24);
}

static int checked_image_size(uint32_t width, uint32_t height, uint32_t capacity,
    uint32_t *stride, uint32_t *length)
{
    uint64_t row;
    uint64_t total;
    if (width == 0 || height == 0 || width > DEFENDER_MEDIA_MAX_DIMENSION ||
        height > DEFENDER_MEDIA_MAX_DIMENSION) return 0;
    row = (uint64_t)width * 4U;
    total = row * height;
    if (row > UINT32_MAX || total > capacity || total > UINT32_MAX) return 0;
    *stride = (uint32_t)row;
    *length = (uint32_t)total;
    return 1;
}

static int decode_bmp(const uint8_t *input, uint32_t input_length,
    uint8_t *output, uint32_t capacity, struct defender_media_provider_result *result)
{
    if (input_length < 54 || input[0] != 'B' || input[1] != 'M') return DEFENDER_MEDIA_MALFORMED;
    uint32_t pixel_offset = read32le(input + 10);
    uint32_t dib_size = read32le(input + 14);
    int32_t signed_width = (int32_t)read32le(input + 18);
    int32_t signed_height = (int32_t)read32le(input + 22);
    uint16_t planes = read16le(input + 26);
    uint16_t bits = read16le(input + 28);
    uint32_t compression = read32le(input + 30);
    if (dib_size < 40 || signed_width <= 0 || signed_height == 0 || planes != 1 ||
        (bits != 24 && bits != 32) || compression != 0 || pixel_offset >= input_length) return DEFENDER_MEDIA_UNSUPPORTED;
    uint32_t width = (uint32_t)signed_width;
    uint32_t height = signed_height < 0 ? (uint32_t)(-signed_height) : (uint32_t)signed_height;
    uint32_t output_stride, output_length;
    if (!checked_image_size(width, height, capacity, &output_stride, &output_length)) return DEFENDER_MEDIA_LIMIT;
    uint64_t source_stride = (((uint64_t)width * bits + 31U) / 32U) * 4U;
    if (source_stride > UINT32_MAX || pixel_offset + source_stride * height > input_length) return DEFENDER_MEDIA_MALFORMED;
    for (uint32_t y = 0; y < height; y++)
    {
        uint32_t source_y = signed_height < 0 ? y : height - 1U - y;
        const uint8_t *source = input + pixel_offset + source_y * (uint32_t)source_stride;
        uint8_t *destination = output + y * output_stride;
        for (uint32_t x = 0; x < width; x++)
        {
            destination[x * 4U + 0U] = source[x * (bits / 8U) + 0U];
            destination[x * 4U + 1U] = source[x * (bits / 8U) + 1U];
            destination[x * 4U + 2U] = source[x * (bits / 8U) + 2U];
            destination[x * 4U + 3U] = bits == 32 ? source[x * 4U + 3U] : 255U;
        }
    }
    result->width = width; result->height = height; result->stride = output_stride;
    result->output_length = output_length; result->frame_count = 1; result->has_alpha = bits == 32 ? 1U : 0U;
    return DEFENDER_MEDIA_OK;
}

static int decode_png(const uint8_t *input, uint32_t input_length,
    uint8_t *output, uint32_t capacity, struct defender_media_provider_result *result)
{
    png_image image;
    memset(&image, 0, sizeof(image));
    image.version = PNG_IMAGE_VERSION;
    if (!png_image_begin_read_from_memory(&image, input, input_length)) return DEFENDER_MEDIA_MALFORMED;
    if (image.width == 0 || image.height == 0 || image.width > DEFENDER_MEDIA_MAX_DIMENSION ||
        image.height > DEFENDER_MEDIA_MAX_DIMENSION) { png_image_free(&image); return DEFENDER_MEDIA_LIMIT; }
    image.format = PNG_FORMAT_BGRA;
    uint32_t stride, output_length;
    if (!checked_image_size(image.width, image.height, capacity, &stride, &output_length))
    { png_image_free(&image); return DEFENDER_MEDIA_LIMIT; }
    if (!png_image_finish_read(&image, 0, output, (png_int_32)stride, 0))
    { png_image_free(&image); return DEFENDER_MEDIA_MALFORMED; }
    result->width = image.width; result->height = image.height; result->stride = stride;
    result->output_length = output_length; result->frame_count = 1; result->has_alpha = 1;
    png_image_free(&image);
    return DEFENDER_MEDIA_OK;
}

static int decode_jpeg(const uint8_t *input, uint32_t input_length,
    uint8_t *output, uint32_t capacity, struct defender_media_provider_result *result)
{
    struct jpeg_decompress_struct decoder;
    struct defender_jpeg_error error;
    memset(&decoder, 0, sizeof(decoder));
    memset(&error, 0, sizeof(error));
    decoder.err = jpeg_std_error(&error.base);
    error.base.error_exit = jpeg_failure;
    jpeg_create_decompress(&decoder);
    jpeg_mem_src(&decoder, input, input_length);
    if (jpeg_read_header(&decoder, TRUE) != JPEG_HEADER_OK) { jpeg_destroy_decompress(&decoder); return DEFENDER_MEDIA_MALFORMED; }
    decoder.out_color_space = JCS_EXT_BGRA;
    decoder.do_fancy_upsampling = TRUE;
    decoder.dct_method = JDCT_IFAST;
    if (!jpeg_start_decompress(&decoder)) { jpeg_destroy_decompress(&decoder); return DEFENDER_MEDIA_MALFORMED; }
    uint32_t stride, output_length;
    if (!checked_image_size(decoder.output_width, decoder.output_height, capacity, &stride, &output_length))
    { jpeg_abort_decompress(&decoder); jpeg_destroy_decompress(&decoder); return DEFENDER_MEDIA_LIMIT; }
    while (decoder.output_scanline < decoder.output_height)
    {
        JSAMPROW row[1];
        row[0] = output + (uint32_t)decoder.output_scanline * stride;
        if (jpeg_read_scanlines(&decoder, row, 1) != 1) { jpeg_abort_decompress(&decoder); jpeg_destroy_decompress(&decoder); return DEFENDER_MEDIA_MALFORMED; }
    }
    if (!jpeg_finish_decompress(&decoder)) { jpeg_destroy_decompress(&decoder); return DEFENDER_MEDIA_MALFORMED; }
    result->width = decoder.output_width; result->height = decoder.output_height; result->stride = stride;
    result->output_length = output_length; result->frame_count = 1; result->has_alpha = 0;
    jpeg_destroy_decompress(&decoder);
    return DEFENDER_MEDIA_OK;
}

static int decode_webp(const uint8_t *input, uint32_t input_length,
    uint8_t *output, uint32_t capacity, struct defender_media_provider_result *result)
{
    int width = 0, height = 0;
    if (!WebPGetInfo(input, input_length, &width, &height) || width <= 0 || height <= 0) return DEFENDER_MEDIA_MALFORMED;
    uint32_t stride, output_length;
    if (!checked_image_size((uint32_t)width, (uint32_t)height, capacity, &stride, &output_length)) return DEFENDER_MEDIA_LIMIT;
    if (WebPDecodeBGRAInto(input, input_length, output, capacity, (int)stride) == 0) return DEFENDER_MEDIA_MALFORMED;
    result->width = (uint32_t)width; result->height = (uint32_t)height; result->stride = stride;
    result->output_length = output_length; result->frame_count = 1; result->has_alpha = 1;
    return DEFENDER_MEDIA_OK;
}

struct gif_reader { const uint8_t *data; uint32_t length; uint32_t position; };
static int gif_read(struct gif_reader *reader, uint8_t *value)
{
    if (reader->position >= reader->length) return 0;
    *value = reader->data[reader->position++]; return 1;
}
static int gif_skip_subblocks(struct gif_reader *reader)
{
    uint8_t count;
    for (;;)
    {
        if (!gif_read(reader, &count)) return 0;
        if (count == 0) return 1;
        if (reader->position > reader->length - count) return 0;
        reader->position += count;
    }
}
static int gif_read_subblocks(struct gif_reader *reader, uint8_t *destination, uint32_t capacity, uint32_t *length)
{
    uint8_t count; uint32_t written = 0;
    for (;;)
    {
        if (!gif_read(reader, &count)) return 0;
        if (count == 0) break;
        if (reader->position > reader->length - count || written > capacity - count) return 0;
        memcpy(destination + written, reader->data + reader->position, count);
        reader->position += count;
        written += count;
    }
    *length = written; return 1;
}

static int gif_lzw(const uint8_t *compressed, uint32_t compressed_length, uint8_t minimum_code_size,
    uint8_t *indices, uint32_t pixel_count)
{
    uint16_t prefix[4096]; uint8_t suffix[4096]; uint8_t stack[4096];
    uint32_t bit_position = 0, output_position = 0, stack_size = 0;
    uint32_t clear_code = 1U << minimum_code_size;
    uint32_t end_code = clear_code + 1U;
    uint32_t next_code = end_code + 1U;
    uint32_t code_size = minimum_code_size + 1U;
    int32_t old_code = -1; uint8_t first = 0;
    if (minimum_code_size < 2 || minimum_code_size > 8) return 0;
    for (uint32_t i = 0; i < clear_code; i++) { prefix[i] = 0; suffix[i] = (uint8_t)i; }
    while (output_position < pixel_count)
    {
        if (bit_position + code_size > compressed_length * 8U) return 0;
        uint32_t byte_position = bit_position >> 3;
        uint32_t accumulator = compressed[byte_position];
        if (byte_position + 1U < compressed_length) accumulator |= (uint32_t)compressed[byte_position + 1U] << 8;
        if (byte_position + 2U < compressed_length) accumulator |= (uint32_t)compressed[byte_position + 2U] << 16;
        uint32_t code = (accumulator >> (bit_position & 7U)) & ((1U << code_size) - 1U);
        bit_position += code_size;
        if (code == clear_code) { next_code = end_code + 1U; code_size = minimum_code_size + 1U; old_code = -1; continue; }
        if (code == end_code) break;
        if (code >= 4096U) return 0;
        uint32_t current = code;
        if (old_code < 0)
        {
            if (current >= clear_code) return 0;
            indices[output_position++] = suffix[current]; first = suffix[current]; old_code = (int32_t)current; continue;
        }
        if (current >= next_code)
        {
            if (current != next_code || stack_size >= 4096U) return 0;
            stack[stack_size++] = first; current = (uint32_t)old_code;
        }
        while (current >= clear_code)
        {
            if (current >= next_code || stack_size >= 4096U) return 0;
            stack[stack_size++] = suffix[current]; current = prefix[current];
        }
        first = suffix[current];
        if (stack_size >= 4096U) return 0;
        stack[stack_size++] = first;
        while (stack_size != 0 && output_position < pixel_count) indices[output_position++] = stack[--stack_size];
        if (next_code < 4096U)
        {
            prefix[next_code] = (uint16_t)old_code; suffix[next_code] = first; next_code++;
            if (next_code == (1U << code_size) && code_size < 12U) code_size++;
        }
        old_code = (int32_t)code;
    }
    return output_position == pixel_count;
}

static int decode_gif(const uint8_t *input, uint32_t input_length,
    uint8_t *output, uint32_t capacity, struct defender_media_provider_result *result)
{
    if (input_length < 13 || (memcmp(input, "GIF87a", 6) != 0 && memcmp(input, "GIF89a", 6) != 0))
        return DEFENDER_MEDIA_MALFORMED;
    struct gif_reader reader = { input, input_length, 6 };
    uint16_t screen_width = read16le(input + reader.position); reader.position += 2;
    uint16_t screen_height = read16le(input + reader.position); reader.position += 2;
    uint8_t packed = input[reader.position++]; reader.position += 2;
    uint8_t global_table[256 * 3]; uint32_t global_count = 0;
    if ((packed & 0x80U) != 0)
    {
        global_count = 1U << ((packed & 7U) + 1U);
        uint32_t bytes = global_count * 3U;
        if (reader.position > reader.length - bytes) return DEFENDER_MEDIA_MALFORMED;
        memcpy(global_table, input + reader.position, bytes); reader.position += bytes;
    }
    uint8_t transparent_index = 0; int has_transparency = 0;
    while (reader.position < reader.length)
    {
        uint8_t marker = input[reader.position++];
        if (marker == 0x3BU) break;
        if (marker == 0x21U)
        {
            uint8_t label; if (!gif_read(&reader, &label)) return DEFENDER_MEDIA_MALFORMED;
            if (label == 0xF9U)
            {
                uint8_t block_size; if (!gif_read(&reader, &block_size) || block_size != 4 || reader.position > reader.length - 5U) return DEFENDER_MEDIA_MALFORMED;
                uint8_t control = input[reader.position++]; reader.position += 2; transparent_index = input[reader.position++];
                if (input[reader.position++] != 0) return DEFENDER_MEDIA_MALFORMED;
                has_transparency = (control & 1U) != 0;
            }
            else if (!gif_skip_subblocks(&reader)) return DEFENDER_MEDIA_MALFORMED;
            continue;
        }
        if (marker != 0x2CU || reader.position > reader.length - 9U) return DEFENDER_MEDIA_MALFORMED;
        uint16_t left = read16le(input + reader.position); reader.position += 2;
        uint16_t top = read16le(input + reader.position); reader.position += 2;
        uint16_t width = read16le(input + reader.position); reader.position += 2;
        uint16_t height = read16le(input + reader.position); reader.position += 2;
        uint8_t image_packed = input[reader.position++];
        if (width == 0 || height == 0 || left + width > screen_width || top + height > screen_height) return DEFENDER_MEDIA_MALFORMED;
        uint8_t local_table[256 * 3]; uint8_t *table = global_table; uint32_t table_count = global_count;
        if ((image_packed & 0x80U) != 0)
        {
            table_count = 1U << ((image_packed & 7U) + 1U); uint32_t bytes = table_count * 3U;
            if (reader.position > reader.length - bytes) return DEFENDER_MEDIA_MALFORMED;
            memcpy(local_table, input + reader.position, bytes); reader.position += bytes; table = local_table;
        }
        if (table_count == 0) return DEFENDER_MEDIA_MALFORMED;
        uint8_t minimum_code_size; if (!gif_read(&reader, &minimum_code_size)) return DEFENDER_MEDIA_MALFORMED;
        uint8_t *compressed = (uint8_t *)malloc(input_length);
        uint8_t *indices = (uint8_t *)malloc((uint32_t)width * height);
        if (compressed == 0 || indices == 0) return DEFENDER_MEDIA_NO_MEMORY;
        uint32_t compressed_length;
        if (!gif_read_subblocks(&reader, compressed, input_length, &compressed_length) ||
            !gif_lzw(compressed, compressed_length, minimum_code_size, indices, (uint32_t)width * height))
            return DEFENDER_MEDIA_MALFORMED;
        uint32_t stride, output_length;
        if (!checked_image_size(screen_width, screen_height, capacity, &stride, &output_length)) return DEFENDER_MEDIA_LIMIT;
        memset(output, 0, output_length);
        static const uint16_t interlace_start[4] = { 0, 4, 2, 1 };
        static const uint16_t interlace_step[4] = { 8, 8, 4, 2 };
        uint32_t source_row = 0;
        for (uint32_t pass = 0; pass < ((image_packed & 0x40U) != 0 ? 4U : 1U); pass++)
        {
            uint32_t y_start = (image_packed & 0x40U) != 0 ? interlace_start[pass] : 0;
            uint32_t y_step = (image_packed & 0x40U) != 0 ? interlace_step[pass] : 1;
            for (uint32_t y = y_start; y < height; y += y_step)
            {
                for (uint32_t x = 0; x < width; x++)
                {
                    uint8_t index = indices[source_row * width + x]; if (index >= table_count) return DEFENDER_MEDIA_MALFORMED;
                    uint8_t *pixel = output + ((uint32_t)top + y) * stride + ((uint32_t)left + x) * 4U;
                    pixel[0] = table[index * 3U + 2U]; pixel[1] = table[index * 3U + 1U]; pixel[2] = table[index * 3U + 0U];
                    pixel[3] = has_transparency && index == transparent_index ? 0U : 255U;
                }
                source_row++;
            }
        }
        result->width = screen_width; result->height = screen_height; result->stride = stride;
        result->output_length = output_length; result->frame_count = 1; result->has_alpha = has_transparency ? 1U : 0U;
        return DEFENDER_MEDIA_OK;
    }
    return DEFENDER_MEDIA_MALFORMED;
}

int defender_media_decode(const uint8_t *input, uint32_t input_length,
    uint8_t *output, uint32_t output_capacity, uint32_t codec,
    struct defender_media_provider_result *result)
{
    if (input == 0 || output == 0 || result == 0 || input_length == 0 ||
        input_length > DEFENDER_MEDIA_MAX_INPUT || output_capacity == 0 || output_capacity > DEFENDER_MEDIA_MAX_OUTPUT)
        return DEFENDER_MEDIA_BAD_REQUEST;
    memset(result, 0, sizeof(*result)); result->magic = DEFENDER_MEDIA_RESULT_MAGIC; result->abi_version = DEFENDER_MEDIA_PROVIDER_ABI;
    if (codec == DEFENDER_CODEC_AUTO)
    {
        if (input_length >= 8 && input[0] == 0x89 && memcmp(input + 1, "PNG\r\n\x1A\n", 7) == 0) codec = DEFENDER_CODEC_PNG;
        else if (input_length >= 3 && input[0] == 0xFF && input[1] == 0xD8 && input[2] == 0xFF) codec = DEFENDER_CODEC_JPEG;
        else if (input_length >= 6 && (memcmp(input, "GIF87a", 6) == 0 || memcmp(input, "GIF89a", 6) == 0)) codec = DEFENDER_CODEC_GIF;
        else if (input_length >= 12 && memcmp(input, "RIFF", 4) == 0 && memcmp(input + 8, "WEBP", 4) == 0) codec = DEFENDER_CODEC_WEBP;
        else if (input_length >= 2 && input[0] == 'B' && input[1] == 'M') codec = DEFENDER_CODEC_BMP;
        else return DEFENDER_MEDIA_UNSUPPORTED;
    }
    result->codec = codec;
    switch (codec)
    {
        case DEFENDER_CODEC_BMP: return decode_bmp(input, input_length, output, output_capacity, result);
        case DEFENDER_CODEC_PNG: return decode_png(input, input_length, output, output_capacity, result);
        case DEFENDER_CODEC_JPEG: return decode_jpeg(input, input_length, output, output_capacity, result);
        case DEFENDER_CODEC_GIF: return decode_gif(input, input_length, output, output_capacity, result);
        case DEFENDER_CODEC_WEBP: return decode_webp(input, input_length, output, output_capacity, result);
        default: return DEFENDER_MEDIA_UNSUPPORTED;
    }
}

#ifndef DEFENDER_MEDIA_LIBRARY
int main(int argc, char **argv)
{
    (void)argc; (void)argv;
    struct defender_media_provider_request *request =
        (struct defender_media_provider_request *)(uintptr_t)DEFENDER_MEDIA_CONTROL_ADDRESS;
    struct defender_media_provider_result *result =
        (struct defender_media_provider_result *)(uintptr_t)(DEFENDER_MEDIA_CONTROL_ADDRESS + 4096U);
    const uint8_t *input = (const uint8_t *)(uintptr_t)DEFENDER_MEDIA_INPUT_ADDRESS;
    uint8_t *output = (uint8_t *)(uintptr_t)DEFENDER_MEDIA_OUTPUT_ADDRESS;
    memset(result, 0, sizeof(*result)); result->magic = DEFENDER_MEDIA_RESULT_MAGIC; result->abi_version = DEFENDER_MEDIA_PROVIDER_ABI;
    if (request->magic != DEFENDER_MEDIA_REQUEST_MAGIC || request->abi_version != DEFENDER_MEDIA_PROVIDER_ABI ||
        request->operation != DEFENDER_MEDIA_DECODE_IMAGE || request->input_length > DEFENDER_MEDIA_MAX_INPUT ||
        request->output_capacity > DEFENDER_MEDIA_MAX_OUTPUT)
    { result->status = DEFENDER_MEDIA_BAD_REQUEST; return 64; }
    result->status = (uint32_t)defender_media_decode(input, request->input_length, output,
        request->output_capacity, request->codec, result);
    return result->status == DEFENDER_MEDIA_OK ? 0 : 65 + (int)result->status;
}
#endif
