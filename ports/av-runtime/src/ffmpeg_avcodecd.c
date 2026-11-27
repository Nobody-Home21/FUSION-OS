#define _FILE_OFFSET_BITS 64
#include "defender_av_provider.h"

#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include <libavcodec/avcodec.h>
#include <libavformat/avformat.h>
#include <libavutil/channel_layout.h>
#include <libavutil/error.h>
#include <libavutil/imgutils.h>
#include <libavutil/mem.h>
#include <libavutil/opt.h>
#include <libavutil/samplefmt.h>
#include <libswresample/swresample.h>
#include <libswscale/swscale.h>

struct memory_reader {
    const uint8_t *data;
    size_t length;
    size_t position;
};

static int memory_read(void *opaque, uint8_t *buffer, int capacity)
{
    struct memory_reader *reader = (struct memory_reader *)opaque;
    size_t remaining;
    size_t amount;
    if (reader == NULL || buffer == NULL || capacity <= 0) return AVERROR(EINVAL);
    if (reader->position >= reader->length) return AVERROR_EOF;
    remaining = reader->length - reader->position;
    amount = remaining < (size_t)capacity ? remaining : (size_t)capacity;
    memcpy(buffer, reader->data + reader->position, amount);
    reader->position += amount;
    return (int)amount;
}

static int64_t memory_seek(void *opaque, int64_t offset, int whence)
{
    struct memory_reader *reader = (struct memory_reader *)opaque;
    int64_t base;
    int64_t position;
    if (reader == NULL) return AVERROR(EINVAL);
    if ((whence & AVSEEK_SIZE) != 0) return (int64_t)reader->length;
    whence &= ~AVSEEK_FORCE;
    if (whence == SEEK_SET) base = 0;
    else if (whence == SEEK_CUR) base = (int64_t)reader->position;
    else if (whence == SEEK_END) base = (int64_t)reader->length;
    else return AVERROR(EINVAL);
    if ((offset > 0 && base > INT64_MAX - offset) || (offset < 0 && base < -offset))
        return AVERROR(EOVERFLOW);
    position = base + offset;
    if (position < 0 || (uint64_t)position > reader->length) return AVERROR(EINVAL);
    reader->position = (size_t)position;
    return position;
}

static int token_matches(const char *list, const char *wanted)
{
    size_t wanted_length;
    const char *cursor;
    if (list == NULL || wanted == NULL) return 0;
    wanted_length = strlen(wanted);
    cursor = list;
    while (*cursor != 0)
    {
        const char *end = strchr(cursor, ',');
        size_t length = end == NULL ? strlen(cursor) : (size_t)(end - cursor);
        if (length == wanted_length && memcmp(cursor, wanted, wanted_length) == 0) return 1;
        if (end == NULL) break;
        cursor = end + 1;
    }
    return 0;
}

static int format_allowed(const AVInputFormat *format)
{
    const char *name = format == NULL ? NULL : format->name;
    return token_matches(name, "wav") || token_matches(name, "ogg") ||
        token_matches(name, "matroska") || token_matches(name, "webm") ||
        token_matches(name, "mov") || token_matches(name, "mp4") ||
        token_matches(name, "m4a") || token_matches(name, "3gp") ||
        token_matches(name, "3g2") || token_matches(name, "mj2");
}

static uint32_t defender_codec(enum AVCodecID codec)
{
    switch (codec)
    {
        case AV_CODEC_ID_PCM_U8:
        case AV_CODEC_ID_PCM_S16LE:
        case AV_CODEC_ID_PCM_S16BE: return DEFENDER_CODEC_PCM;
        case AV_CODEC_ID_VORBIS: return DEFENDER_CODEC_VORBIS;
        case AV_CODEC_ID_VP8: return DEFENDER_CODEC_VP8;
        case AV_CODEC_ID_VP9: return DEFENDER_CODEC_VP9;
        case AV_CODEC_ID_H264: return DEFENDER_CODEC_H264;
        case AV_CODEC_ID_AAC: return DEFENDER_CODEC_AAC;
        default: return DEFENDER_CODEC_UNKNOWN;
    }
}

static int open_input(const uint8_t *input, size_t input_length, struct memory_reader *reader,
    AVFormatContext **format_out, AVIOContext **io_out)
{
    AVFormatContext *format = NULL;
    AVIOContext *io = NULL;
    uint8_t *io_buffer = NULL;
    int result;
    if (input == NULL || input_length == 0 || reader == NULL || format_out == NULL || io_out == NULL)
        return AVERROR(EINVAL);
    memset(reader, 0, sizeof(*reader));
    reader->data = input;
    reader->length = input_length;
    io_buffer = av_malloc(32768U);
    if (io_buffer == NULL) return AVERROR(ENOMEM);
    io = avio_alloc_context(io_buffer, 32768, 0, reader, memory_read, NULL, memory_seek);
    if (io == NULL) { av_free(io_buffer); return AVERROR(ENOMEM); }
    format = avformat_alloc_context();
    if (format == NULL) { avio_context_free(&io); return AVERROR(ENOMEM); }
    format->pb = io;
    format->flags |= AVFMT_FLAG_CUSTOM_IO;
    format->probesize = input_length < (1U << 20) ? (int64_t)input_length : (1U << 20);
    format->max_analyze_duration = 5LL * AV_TIME_BASE;
    result = avformat_open_input(&format, NULL, NULL, NULL);
    if (result < 0) { avformat_free_context(format); avio_context_free(&io); return result; }
    if (!format_allowed(format->iformat))
    {
        avformat_close_input(&format);
        avio_context_free(&io);
        return AVERROR(EPERM);
    }
    result = avformat_find_stream_info(format, NULL);
    if (result < 0) { avformat_close_input(&format); avio_context_free(&io); return result; }
    *format_out = format;
    *io_out = io;
    return 0;
}

static void close_input(AVFormatContext **format, AVIOContext **io)
{
    if (format != NULL && *format != NULL) avformat_close_input(format);
    if (io != NULL && *io != NULL) avio_context_free(io);
}

static int select_stream(AVFormatContext *format, enum AVMediaType type, uint32_t requested)
{
    unsigned index;
    if (format == NULL) return AVERROR(EINVAL);
    if (requested != UINT32_MAX)
    {
        if (requested >= format->nb_streams ||
            format->streams[requested]->codecpar->codec_type != type) return AVERROR_STREAM_NOT_FOUND;
        return (int)requested;
    }
    for (index = 0; index < format->nb_streams; index++)
        if (format->streams[index]->codecpar->codec_type == type) return (int)index;
    return AVERROR_STREAM_NOT_FOUND;
}

static AVCodecContext *open_decoder(AVStream *stream, int *error)
{
    const AVCodec *decoder;
    AVCodecContext *context;
    int result;
    if (stream == NULL || error == NULL) return NULL;
    decoder = avcodec_find_decoder(stream->codecpar->codec_id);
    if (decoder == NULL || defender_codec(stream->codecpar->codec_id) == DEFENDER_CODEC_UNKNOWN)
    { *error = AVERROR_DECODER_NOT_FOUND; return NULL; }
    context = avcodec_alloc_context3(decoder);
    if (context == NULL) { *error = AVERROR(ENOMEM); return NULL; }
    result = avcodec_parameters_to_context(context, stream->codecpar);
    if (result < 0) { avcodec_free_context(&context); *error = result; return NULL; }
    context->thread_count = 1;
    context->thread_type = 0;
    result = avcodec_open2(context, decoder, NULL);
    if (result < 0) { avcodec_free_context(&context); *error = result; return NULL; }
    *error = 0;
    return context;
}

static uint64_t duration_microseconds(AVFormatContext *format, AVStream *stream)
{
    if (format != NULL && format->duration > 0) return (uint64_t)format->duration;
    if (stream != NULL && stream->duration > 0)
        return (uint64_t)av_rescale_q(stream->duration, stream->time_base, AV_TIME_BASE_Q);
    return 0;
}

static int probe_media(AVFormatContext *format, struct defender_av_result *result)
{
    unsigned index;
    if (format == NULL || result == NULL) return AVERROR(EINVAL);
    for (index = 0; index < format->nb_streams; index++)
    {
        AVCodecParameters *parameters = format->streams[index]->codecpar;
        uint32_t codec = defender_codec(parameters->codec_id);
        if (codec == DEFENDER_CODEC_UNKNOWN) continue;
        result->codec = codec;
        result->duration_microseconds = duration_microseconds(format, format->streams[index]);
        if (parameters->codec_type == AVMEDIA_TYPE_AUDIO)
        {
            result->media_kind = DEFENDER_AV_MEDIA_AUDIO;
            result->sample_rate = (uint32_t)parameters->sample_rate;
            result->channels = (uint32_t)parameters->ch_layout.nb_channels;
            return 0;
        }
        if (parameters->codec_type == AVMEDIA_TYPE_VIDEO)
        {
            result->media_kind = DEFENDER_AV_MEDIA_VIDEO;
            result->width = (uint32_t)parameters->width;
            result->height = (uint32_t)parameters->height;
            return 0;
        }
    }
    return AVERROR_STREAM_NOT_FOUND;
}

static int decode_audio(AVFormatContext *format, uint32_t requested_stream, uint8_t *output,
    size_t output_capacity, const struct defender_av_request *request, struct defender_av_result *result)
{
    int stream_index;
    AVStream *stream;
    AVCodecContext *decoder = NULL;
    AVPacket *packet = NULL;
    AVFrame *frame = NULL;
    SwrContext *resampler = NULL;
    AVChannelLayout output_layout = {0};
    size_t total = 0;
    int error = 0;
    int end_of_input = 0;
    if (format == NULL || output == NULL || request == NULL || result == NULL) return AVERROR(EINVAL);
    stream_index = select_stream(format, AVMEDIA_TYPE_AUDIO, requested_stream);
    if (stream_index < 0) return stream_index;
    stream = format->streams[stream_index];
    decoder = open_decoder(stream, &error);
    if (decoder == NULL) return error;
    if (decoder->sample_rate <= 0 || decoder->sample_rate > (int)request->maximum_sample_rate ||
        decoder->ch_layout.nb_channels <= 0 ||
        decoder->ch_layout.nb_channels > (int)request->maximum_channels)
    { error = AVERROR(EINVAL); goto done; }
    av_channel_layout_copy(&output_layout, &decoder->ch_layout);
    error = swr_alloc_set_opts2(&resampler, &output_layout, AV_SAMPLE_FMT_S16, decoder->sample_rate,
        &decoder->ch_layout, decoder->sample_fmt, decoder->sample_rate, 0, NULL);
    if (error < 0 || resampler == NULL) goto done;
    error = swr_init(resampler);
    if (error < 0) goto done;
    packet = av_packet_alloc();
    frame = av_frame_alloc();
    if (packet == NULL || frame == NULL) { error = AVERROR(ENOMEM); goto done; }
    while (total < output_capacity)
    {
        if (!end_of_input)
        {
            error = av_read_frame(format, packet);
            if (error < 0)
            {
                end_of_input = 1;
                error = avcodec_send_packet(decoder, NULL);
            }
            else if (packet->stream_index == stream_index)
                error = avcodec_send_packet(decoder, packet);
            else error = 0;
            av_packet_unref(packet);
            if (error < 0 && error != AVERROR(EAGAIN)) goto done;
        }
        while (1)
        {
            int output_samples;
            uint8_t *output_planes[1];
            int available_samples;
            error = avcodec_receive_frame(decoder, frame);
            if (error == AVERROR(EAGAIN)) break;
            if (error == AVERROR_EOF) { result->end_of_stream = 1U; error = 0; goto complete; }
            if (error < 0) goto done;
            available_samples = (int)((output_capacity - total) /
                ((size_t)decoder->ch_layout.nb_channels * 2U));
            if (available_samples <= 0) { error = AVERROR(ENOSPC); goto done; }
            output_planes[0] = output + total;
            output_samples = swr_convert(resampler, output_planes, available_samples,
                (const uint8_t * const *)frame->extended_data, frame->nb_samples);
            if (output_samples < 0) { error = output_samples; goto done; }
            total += (size_t)output_samples * (size_t)decoder->ch_layout.nb_channels * 2U;
            av_frame_unref(frame);
        }
        if (end_of_input && error == AVERROR(EAGAIN)) continue;
    }
complete:
    result->media_kind = DEFENDER_AV_MEDIA_AUDIO;
    result->codec = defender_codec(decoder->codec_id);
    result->output_length = (uint32_t)total;
    result->sample_rate = (uint32_t)decoder->sample_rate;
    result->channels = (uint32_t)decoder->ch_layout.nb_channels;
    result->bits_per_sample = 16U;
    result->duration_microseconds = duration_microseconds(format, stream);
    error = total == 0 ? AVERROR_INVALIDDATA : 0;
done:
    if (resampler != NULL) swr_free(&resampler);
    av_channel_layout_uninit(&output_layout);
    av_frame_free(&frame);
    av_packet_free(&packet);
    avcodec_free_context(&decoder);
    return error;
}

static int decode_video(AVFormatContext *format, uint32_t requested_stream, uint8_t *output,
    size_t output_capacity, const struct defender_av_request *request, struct defender_av_result *result)
{
    int stream_index;
    AVStream *stream;
    AVCodecContext *decoder = NULL;
    AVPacket *packet = NULL;
    AVFrame *frame = NULL;
    struct SwsContext *scaler = NULL;
    int error = 0;
    int end_of_input = 0;
    int64_t target_timestamp;
    if (format == NULL || output == NULL || request == NULL || result == NULL) return AVERROR(EINVAL);
    stream_index = select_stream(format, AVMEDIA_TYPE_VIDEO, requested_stream);
    if (stream_index < 0) return stream_index;
    stream = format->streams[stream_index];
    decoder = open_decoder(stream, &error);
    if (decoder == NULL) return error;
    if (decoder->width <= 0 || decoder->height <= 0 || decoder->width > (int)request->maximum_width ||
        decoder->height > (int)request->maximum_height ||
        (uint64_t)decoder->width * (uint64_t)decoder->height * 4U > output_capacity)
    { error = AVERROR(EINVAL); goto done; }
    target_timestamp = av_rescale_q((int64_t)request->target_time_microseconds, AV_TIME_BASE_Q,
        stream->time_base);
    if (request->target_time_microseconds != 0)
    {
        error = av_seek_frame(format, stream_index, target_timestamp, AVSEEK_FLAG_BACKWARD);
        if (error < 0) goto done;
        avcodec_flush_buffers(decoder);
    }
    packet = av_packet_alloc();
    frame = av_frame_alloc();
    if (packet == NULL || frame == NULL) { error = AVERROR(ENOMEM); goto done; }
    while (1)
    {
        if (!end_of_input)
        {
            error = av_read_frame(format, packet);
            if (error < 0)
            {
                end_of_input = 1;
                error = avcodec_send_packet(decoder, NULL);
            }
            else if (packet->stream_index == stream_index)
                error = avcodec_send_packet(decoder, packet);
            else error = 0;
            av_packet_unref(packet);
            if (error < 0 && error != AVERROR(EAGAIN)) goto done;
        }
        while (1)
        {
            int64_t frame_timestamp;
            uint8_t *planes[4] = { output, NULL, NULL, NULL };
            int strides[4] = { decoder->width * 4, 0, 0, 0 };
            error = avcodec_receive_frame(decoder, frame);
            if (error == AVERROR(EAGAIN)) break;
            if (error == AVERROR_EOF) { result->end_of_stream = 1U; error = AVERROR_INVALIDDATA; goto done; }
            if (error < 0) goto done;
            frame_timestamp = frame->best_effort_timestamp;
            if (request->target_time_microseconds != 0 && frame_timestamp != AV_NOPTS_VALUE &&
                frame_timestamp < target_timestamp) { av_frame_unref(frame); continue; }
            scaler = sws_getContext(decoder->width, decoder->height, decoder->pix_fmt,
                decoder->width, decoder->height, AV_PIX_FMT_BGRA, SWS_BILINEAR, NULL, NULL, NULL);
            if (scaler == NULL) { error = AVERROR(ENOMEM); goto done; }
            if (sws_scale(scaler, (const uint8_t * const *)frame->data, frame->linesize, 0,
                decoder->height, planes, strides) != decoder->height)
            { error = AVERROR_EXTERNAL; goto done; }
            result->media_kind = DEFENDER_AV_MEDIA_VIDEO;
            result->codec = defender_codec(decoder->codec_id);
            result->width = (uint32_t)decoder->width;
            result->height = (uint32_t)decoder->height;
            result->stride = (uint32_t)strides[0];
            result->pixel_format = 1U; /* BGRA8888 */
            result->output_length = (uint32_t)((uint64_t)strides[0] * (uint64_t)decoder->height);
            result->duration_microseconds = duration_microseconds(format, stream);
            result->presentation_time_microseconds = frame_timestamp == AV_NOPTS_VALUE ? 0U :
                (uint64_t)av_rescale_q(frame_timestamp, stream->time_base, AV_TIME_BASE_Q);
            result->key_frame = (frame->flags & AV_FRAME_FLAG_KEY) != 0 ? 1U : 0U;
            error = 0;
            goto done;
        }
        if (end_of_input && error == AVERROR(EAGAIN)) continue;
    }
done:
    if (scaler != NULL) sws_freeContext(scaler);
    av_frame_free(&frame);
    av_packet_free(&packet);
    avcodec_free_context(&decoder);
    return error;
}

static int perform_operation(const struct defender_av_request *request, const uint8_t *input,
    uint8_t *output, struct defender_av_result *result)
{
    struct memory_reader reader;
    AVFormatContext *format = NULL;
    AVIOContext *io = NULL;
    int error;
    if (request == NULL || input == NULL || output == NULL || result == NULL) return -EINVAL;
    if (request->magic != DEFENDER_AV_REQUEST_MAGIC || request->abi_version != DEFENDER_AV_ABI ||
        request->input_length == 0 || request->input_length > DEFENDER_AV_INPUT_BYTES ||
        request->output_capacity > DEFENDER_AV_OUTPUT_BYTES || request->maximum_width == 0 ||
        request->maximum_width > 4096U || request->maximum_height == 0 ||
        request->maximum_height > 4096U || request->maximum_channels == 0 ||
        request->maximum_channels > 8U || request->maximum_sample_rate < 8000U ||
        request->maximum_sample_rate > 192000U) return -EINVAL;
    av_log_set_level(AV_LOG_QUIET);
    error = open_input(input, request->input_length, &reader, &format, &io);
    if (error < 0) goto done;
    if (request->operation == DEFENDER_AV_OPERATION_PROBE)
        error = probe_media(format, result);
    else if (request->operation == DEFENDER_AV_OPERATION_AUDIO)
        error = decode_audio(format, request->stream_index == 0 ? UINT32_MAX : request->stream_index,
            output, request->output_capacity, request, result);
    else if (request->operation == DEFENDER_AV_OPERATION_VIDEO_FRAME)
        error = decode_video(format, request->stream_index == 0 ? UINT32_MAX : request->stream_index,
            output, request->output_capacity, request, result);
    else error = AVERROR(EINVAL);
done:
    close_input(&format, &io);
    return error < 0 ? error : 0;
}

static int defender_mode(void)
{
    const struct defender_av_request *request =
        (const struct defender_av_request *)(uintptr_t)DEFENDER_AV_CONTROL_ADDRESS;
    struct defender_av_result *result =
        (struct defender_av_result *)(uintptr_t)(DEFENDER_AV_CONTROL_ADDRESS + 4096U);
    const uint8_t *input = (const uint8_t *)(uintptr_t)DEFENDER_AV_INPUT_ADDRESS;
    uint8_t *output = (uint8_t *)(uintptr_t)DEFENDER_AV_OUTPUT_ADDRESS;
    memset(result, 0, sizeof(*result));
    result->magic = DEFENDER_AV_RESULT_MAGIC;
    result->abi_version = DEFENDER_AV_ABI;
    result->status = perform_operation(request, input, output, result);
    return result->status == 0 ? 0 : 1;
}

int main(void)
{
    return defender_mode();
}
