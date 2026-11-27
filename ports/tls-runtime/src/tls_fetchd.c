#define _GNU_SOURCE 1
#include "defender_tls_provider.h"
#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <openssl/err.h>
#include <openssl/pem.h>
#include <openssl/ssl.h>
#include <openssl/x509_vfy.h>
#include <openssl/x509v3.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>


static void secure_zero(void *pointer, size_t length)
{
    volatile unsigned char *current = (volatile unsigned char *)pointer;
    while (length-- != 0) *current++ = 0;
}

static int add_ca_bundle(SSL_CTX *context, const unsigned char *pem, size_t length)
{
    BIO *bio;
    X509_STORE *store;
    int loaded = 0;
    if (context == NULL || pem == NULL || length == 0 || length > DEFENDER_TLS_CA_BYTES) return 0;
    bio = BIO_new_mem_buf(pem, (int)length);
    if (bio == NULL) return 0;
    store = SSL_CTX_get_cert_store(context);
    while (1)
    {
        X509 *certificate = PEM_read_bio_X509_AUX(bio, NULL, NULL, NULL);
        if (certificate == NULL) break;
        if (X509_STORE_add_cert(store, certificate) == 1) loaded++;
        else
        {
            unsigned long error = ERR_peek_last_error();
            if (ERR_GET_REASON(error) == X509_R_CERT_ALREADY_IN_HASH_TABLE)
            {
                ERR_clear_error();
                loaded++;
            }
        }
        X509_free(certificate);
    }
    ERR_clear_error();
    BIO_free(bio);
    return loaded > 0;
}

static uint64_t monotonic_milliseconds(void)
{
    struct timespec value;
    if (clock_gettime(CLOCK_MONOTONIC, &value) != 0) return 0;
    return (uint64_t)value.tv_sec * 1000U + (uint64_t)value.tv_nsec / 1000000U;
}

static int deadline_available(uint64_t deadline)
{
    uint64_t now = monotonic_milliseconds();
    return now != 0 && now < deadline;
}

static int set_socket_timeout_milliseconds(int descriptor, uint32_t milliseconds)
{
    struct timeval timeout;
    timeout.tv_sec = (time_t)(milliseconds / 1000U);
    timeout.tv_usec = (suseconds_t)((milliseconds % 1000U) * 1000U);
    return setsockopt(descriptor, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout)) == 0 &&
        setsockopt(descriptor, SOL_SOCKET, SO_SNDTIMEO, &timeout, sizeof(timeout)) == 0;
}

static int write_all_ssl(SSL *ssl, const unsigned char *data, size_t length, uint64_t deadline)
{
    while (length != 0)
    {
        int written = SSL_write(ssl, data, length > 16384U ? 16384 : (int)length);
        if (written > 0)
        {
            data += (size_t)written;
            length -= (size_t)written;
            continue;
        }
        {
            int error = SSL_get_error(ssl, written);
            if ((error == SSL_ERROR_WANT_READ || error == SSL_ERROR_WANT_WRITE) &&
                deadline_available(deadline)) continue;
        }
        return 0;
    }
    return 1;
}

static int parse_http_status(const unsigned char *response, size_t length)
{
    if (response == NULL || length < 12 || memcmp(response, "HTTP/", 5) != 0) return 0;
    if (response[9] < '0' || response[9] > '9' || response[10] < '0' || response[10] > '9' ||
        response[11] < '0' || response[11] > '9') return 0;
    return (response[9] - '0') * 100 + (response[10] - '0') * 10 + response[11] - '0';
}

static unsigned char ascii_lower(unsigned char value)
{
    return value >= 'A' && value <= 'Z' ? (unsigned char)(value + ('a' - 'A')) : value;
}

static int header_name_equals(const unsigned char *line, size_t line_length, const char *name)
{
    size_t index = 0;
    while (name[index] != 0)
    {
        if (index >= line_length || ascii_lower(line[index]) != (unsigned char)name[index]) return 0;
        index++;
    }
    return index < line_length && line[index] == ':';
}

static int parse_u64(const unsigned char *data, size_t length, size_t *index, uint64_t *value)
{
    uint64_t result = 0;
    size_t position;
    int digits = 0;
    if (data == NULL || index == NULL || value == NULL) return 0;
    position = *index;
    while (position < length && (data[position] == ' ' || data[position] == '\t')) position++;
    while (position < length && data[position] >= '0' && data[position] <= '9')
    {
        unsigned digit = (unsigned)(data[position] - '0');
        if (result > (UINT64_MAX - digit) / 10U) return 0;
        result = result * 10U + digit;
        position++;
        digits++;
    }
    if (digits == 0) return 0;
    *index = position;
    *value = result;
    return 1;
}

static void store_u64(uint64_t value, uint32_t *low, uint32_t *high)
{
    *low = (uint32_t)value;
    *high = (uint32_t)(value >> 32);
}

static void record_failure(struct defender_tls_result *result, uint32_t stage,
    int system_error, int ssl_error, long verify_result)
{
    unsigned long openssl_error;
    if (result == NULL) return;
    result->failure_stage = stage;
    result->system_error = system_error;
    result->ssl_error = ssl_error;
    result->verify_result = (int32_t)verify_result;
    openssl_error = ERR_peek_last_error();
    store_u64((uint64_t)openssl_error, &result->openssl_error_low, &result->openssl_error_high);
}

static void parse_response_metadata(const unsigned char *response, size_t length,
    struct defender_tls_result *result)
{
    size_t line_start = 0;
    if (response == NULL || result == NULL) return;
    while (line_start + 1U < length)
    {
        size_t line_end = line_start;
        while (line_end + 1U < length && !(response[line_end] == '\r' && response[line_end + 1U] == '\n'))
            line_end++;
        if (line_end + 1U >= length) break;
        if (line_end == line_start) break;
        if (header_name_equals(response + line_start, line_end - line_start, "content-length"))
        {
            size_t index = line_start + 15U;
            uint64_t entity_length;
            if (parse_u64(response, line_end, &index, &entity_length))
                store_u64(entity_length, &result->entity_length_low, &result->entity_length_high);
        }
        else if (header_name_equals(response + line_start, line_end - line_start, "content-range"))
        {
            size_t index = line_start + 14U;
            uint64_t range_start, range_end, entity_length;
            while (index < line_end && (response[index] == ' ' || response[index] == '\t')) index++;
            if (index + 5U <= line_end && memcmp(response + index, "bytes", 5U) == 0) index += 5U;
            if (parse_u64(response, line_end, &index, &range_start) && index < line_end && response[index++] == '-' &&
                parse_u64(response, line_end, &index, &range_end))
            {
                store_u64(range_start, &result->content_range_start_low, &result->content_range_start_high);
                store_u64(range_end, &result->content_range_end_low, &result->content_range_end_high);
                if (index < line_end && response[index++] == '/' && parse_u64(response, line_end, &index, &entity_length))
                    store_u64(entity_length, &result->entity_length_low, &result->entity_length_high);
            }
        }
        line_start = line_end + 2U;
    }
}

static size_t find_header_end(const unsigned char *response, size_t length)
{
    size_t index;
    if (response == NULL || length < 4U) return 0;
    for (index = 0; index + 3U < length; index++)
        if (response[index] == '\r' && response[index + 1U] == '\n' &&
            response[index + 2U] == '\r' && response[index + 3U] == '\n')
            return index + 4U;
    return 0;
}

static int line_contains_ascii_token(const unsigned char *line, size_t length, const char *token)
{
    size_t token_length = strlen(token);
    size_t start, index;
    if (token_length == 0 || length < token_length) return 0;
    for (start = 0; start + token_length <= length; start++)
    {
        for (index = 0; index < token_length; index++)
            if (ascii_lower(line[start + index]) != (unsigned char)token[index]) break;
        if (index == token_length) return 1;
    }
    return 0;
}

static int chunked_message_complete(const unsigned char *response, size_t length, size_t body_offset)
{
    size_t position = body_offset;
    while (position < length)
    {
        uint64_t chunk_size = 0;
        int digits = 0;
        while (position < length && response[position] != '\r' && response[position] != '\n')
        {
            unsigned char value = response[position++];
            unsigned digit;
            if (value == ';')
            {
                while (position < length && response[position] != '\r' && response[position] != '\n') position++;
                break;
            }
            if (value >= '0' && value <= '9') digit = (unsigned)(value - '0');
            else if (value >= 'a' && value <= 'f') digit = (unsigned)(value - 'a' + 10);
            else if (value >= 'A' && value <= 'F') digit = (unsigned)(value - 'A' + 10);
            else if (value == ' ' || value == '\t') continue;
            else return 0;
            if (chunk_size > (UINT64_MAX >> 4)) return 0;
            chunk_size = (chunk_size << 4) | digit;
            digits++;
        }
        if (digits == 0 || position + 1U >= length || response[position] != '\r' || response[position + 1U] != '\n')
            return 0;
        position += 2U;
        if (chunk_size == 0)
        {
            if (position + 1U < length && response[position] == '\r' && response[position + 1U] == '\n')
                return 1;
            for (; position + 3U < length; position++)
                if (response[position] == '\r' && response[position + 1U] == '\n' &&
                    response[position + 2U] == '\r' && response[position + 3U] == '\n') return 1;
            return 0;
        }
        if (chunk_size > (uint64_t)(length - position) || position + (size_t)chunk_size + 1U >= length)
            return 0;
        position += (size_t)chunk_size;
        if (response[position] != '\r' || response[position + 1U] != '\n') return 0;
        position += 2U;
    }
    return 0;
}

static int http_message_complete(const unsigned char *response, size_t length, uint32_t operation)
{
    size_t header_end = find_header_end(response, length);
    size_t line_start = 0;
    uint64_t content_length = 0;
    int content_length_present = 0;
    int chunked = 0;
    int status;
    if (header_end == 0) return 0;
    status = parse_http_status(response, length);
    if (operation == DEFENDER_TLS_OPERATION_HEAD || status == 204 || status == 304 ||
        (status >= 100 && status < 200)) return 1;
    while (line_start + 1U < header_end)
    {
        size_t line_end = line_start;
        while (line_end + 1U < header_end && !(response[line_end] == '\r' && response[line_end + 1U] == '\n'))
            line_end++;
        if (line_end == line_start) break;
        if (header_name_equals(response + line_start, line_end - line_start, "content-length"))
        {
            size_t index = line_start + 15U;
            if (parse_u64(response, line_end, &index, &content_length)) content_length_present = 1;
        }
        else if (header_name_equals(response + line_start, line_end - line_start, "transfer-encoding") &&
            line_contains_ascii_token(response + line_start, line_end - line_start, "chunked")) chunked = 1;
        line_start = line_end + 2U;
    }
    if (chunked) return chunked_message_complete(response, length, header_end);
    if (content_length_present)
        return content_length <= (uint64_t)(length - header_end);
    return 0;
}

static int perform_request(const struct defender_tls_request *request,
    const unsigned char *ca_bundle, unsigned char *output, struct defender_tls_result *result)
{
    SSL_CTX *context = NULL;
    SSL *ssl = NULL;
    int descriptor = -1;
    int status = -1;
    struct sockaddr_in address;
    unsigned char http_request[4096];
    int request_length;
    size_t total = 0;
    int read_result;
    X509_VERIFY_PARAM *verify_parameters;
    uint32_t total_timeout_milliseconds;
    uint32_t io_slice_milliseconds;
    uint64_t deadline;
    time_t validation_time;
    long certificate_result;

    if (request == NULL || ca_bundle == NULL || output == NULL || result == NULL) return -22;
    result->failure_stage = DEFENDER_TLS_STAGE_REQUEST;
    result->verify_result = X509_V_OK;
    if (request->magic != DEFENDER_TLS_REQUEST_MAGIC || request->abi_version != DEFENDER_TLS_ABI ||
        (request->operation != DEFENDER_TLS_OPERATION_GET && request->operation != DEFENDER_TLS_OPERATION_HEAD) ||
        request->host_length == 0 || request->host_length > DEFENDER_TLS_MAX_HOST ||
        request->path_length == 0 || request->path_length > DEFENDER_TLS_MAX_PATH ||
        request->ca_length == 0 || request->ca_length > DEFENDER_TLS_CA_BYTES ||
        request->output_capacity == 0 || request->output_capacity > DEFENDER_TLS_OUTPUT_BYTES ||
        request->port == 0 || request->port > 65535U) return -22;
    if (request->host[request->host_length] != 0 || request->path[request->path_length] != 0 ||
        request->path[0] != '/') return -22;

    errno = 0;
    validation_time = time(NULL);
    if (validation_time < (time_t)1577836800)
    {
        record_failure(result, DEFENDER_TLS_STAGE_CLOCK, errno != 0 ? errno : ENOSYS, 0, X509_V_OK);
        return -62;
    }
    store_u64((uint64_t)validation_time, &result->wall_clock_low, &result->wall_clock_high);

    OPENSSL_init_ssl(OPENSSL_INIT_LOAD_SSL_STRINGS | OPENSSL_INIT_LOAD_CRYPTO_STRINGS, NULL);
    context = SSL_CTX_new(TLS_client_method());
    if (context == NULL)
    {
        record_failure(result, DEFENDER_TLS_STAGE_CONTEXT, errno, 0, X509_V_OK);
        status = -71;
        goto cleanup;
    }
    if (SSL_CTX_set_min_proto_version(context,
        (request->flags & DEFENDER_TLS_FLAG_REQUIRE_TLS13) != 0 ? TLS1_3_VERSION : TLS1_2_VERSION) != 1 ||
        SSL_CTX_set_max_proto_version(context, TLS1_3_VERSION) != 1)
    {
        record_failure(result, DEFENDER_TLS_STAGE_CONTEXT, errno, 0, X509_V_OK);
        status = -71;
        goto cleanup;
    }
    SSL_CTX_set_verify(context, SSL_VERIFY_PEER, NULL);
    SSL_CTX_set_options(context, SSL_OP_NO_COMPRESSION | SSL_OP_NO_RENEGOTIATION | SSL_OP_IGNORE_UNEXPECTED_EOF);
    if (!add_ca_bundle(context, ca_bundle, request->ca_length))
    {
        record_failure(result, DEFENDER_TLS_STAGE_TRUST_STORE, errno, 0, X509_V_ERR_UNABLE_TO_GET_ISSUER_CERT_LOCALLY);
        status = -126;
        goto cleanup;
    }

    total_timeout_milliseconds = request->timeout_milliseconds == 0 ? 15000U : request->timeout_milliseconds;
    if (total_timeout_milliseconds < 1000U) total_timeout_milliseconds = 1000U;
    if (total_timeout_milliseconds > 30000U) total_timeout_milliseconds = 30000U;
    deadline = monotonic_milliseconds();
    if (deadline == 0 || UINT64_MAX - deadline < total_timeout_milliseconds)
    {
        record_failure(result, DEFENDER_TLS_STAGE_CLOCK, errno, 0, X509_V_OK);
        status = -110;
        goto cleanup;
    }
    deadline += total_timeout_milliseconds;

    descriptor = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (descriptor < 0)
    {
        record_failure(result, DEFENDER_TLS_STAGE_SOCKET, errno, 0, X509_V_OK);
        status = -errno;
        goto cleanup;
    }
    // The connect syscall uses SO_SNDTIMEO as its bounded handshake deadline.
    if (!set_socket_timeout_milliseconds(descriptor, total_timeout_milliseconds))
    {
        record_failure(result, DEFENDER_TLS_STAGE_SOCKET, errno, 0, X509_V_OK);
        status = -errno;
        goto cleanup;
    }
    memset(&address, 0, sizeof(address));
    address.sin_family = AF_INET;
    address.sin_port = htons((uint16_t)request->port);
    address.sin_addr.s_addr = request->ipv4_network_order;
    if (connect(descriptor, (struct sockaddr *)&address, sizeof(address)) != 0)
    {
        record_failure(result, DEFENDER_TLS_STAGE_CONNECT, errno, 0, X509_V_OK);
        status = -errno;
        goto cleanup;
    }
    if (!deadline_available(deadline))
    {
        record_failure(result, DEFENDER_TLS_STAGE_CONNECT, ETIMEDOUT, 0, X509_V_OK);
        status = -110;
        goto cleanup;
    }
    io_slice_milliseconds = total_timeout_milliseconds < 250U ? total_timeout_milliseconds : 250U;
    if (!set_socket_timeout_milliseconds(descriptor, io_slice_milliseconds))
    {
        record_failure(result, DEFENDER_TLS_STAGE_SOCKET, errno, 0, X509_V_OK);
        status = -errno;
        goto cleanup;
    }

    ssl = SSL_new(context);
    if (ssl == NULL)
    {
        record_failure(result, DEFENDER_TLS_STAGE_SSL, errno, 0, X509_V_OK);
        status = -71;
        goto cleanup;
    }
    if (SSL_set_fd(ssl, descriptor) != 1 || SSL_set_tlsext_host_name(ssl, request->host) != 1)
    {
        record_failure(result, DEFENDER_TLS_STAGE_SSL, errno, 0, X509_V_OK);
        status = -71;
        goto cleanup;
    }
    verify_parameters = SSL_get0_param(ssl);
    X509_VERIFY_PARAM_set_hostflags(verify_parameters, X509_CHECK_FLAG_NO_PARTIAL_WILDCARDS);
    X509_VERIFY_PARAM_set_time(verify_parameters, validation_time);
    if (SSL_set1_host(ssl, request->host) != 1)
    {
        record_failure(result, DEFENDER_TLS_STAGE_SSL, errno, 0, X509_V_OK);
        status = -71;
        goto cleanup;
    }
    while (1)
    {
        int connected = SSL_connect(ssl);
        int ssl_error;
        if (connected == 1) break;
        ssl_error = SSL_get_error(ssl, connected);
        if ((ssl_error == SSL_ERROR_WANT_READ || ssl_error == SSL_ERROR_WANT_WRITE) &&
            deadline_available(deadline)) continue;
        certificate_result = SSL_get_verify_result(ssl);
        record_failure(result, certificate_result == X509_V_OK
            ? DEFENDER_TLS_STAGE_HANDSHAKE : DEFENDER_TLS_STAGE_CERTIFICATE,
            errno, ssl_error, certificate_result);
        status = deadline_available(deadline) ? -71 : -110;
        goto cleanup;
    }
    certificate_result = SSL_get_verify_result(ssl);
    result->verify_result = (int32_t)certificate_result;
    if (certificate_result != X509_V_OK)
    {
        record_failure(result, DEFENDER_TLS_STAGE_CERTIFICATE, errno, 0, certificate_result);
        status = -126;
        goto cleanup;
    }

    if ((request->flags & DEFENDER_TLS_FLAG_RANGE) != 0)
    {
        uint64_t range_start = (uint64_t)request->range_start_low |
            ((uint64_t)request->range_start_high << 32);
        uint64_t range_end = (uint64_t)request->range_end_low |
            ((uint64_t)request->range_end_high << 32);
        if (range_end < range_start) { status = -22; goto cleanup; }
        request_length = snprintf((char *)http_request, sizeof(http_request),
            "%s %s HTTP/1.1\r\nHost: %s\r\nConnection: close\r\nAccept: */*\r\nRange: bytes=%llu-%llu\r\nUser-Agent: DefenderBrowser/0.36\r\n\r\n",
            request->operation == DEFENDER_TLS_OPERATION_HEAD ? "HEAD" : "GET", request->path,
            request->host, (unsigned long long)range_start, (unsigned long long)range_end);
    }
    else
    {
        request_length = snprintf((char *)http_request, sizeof(http_request),
            "%s %s HTTP/1.1\r\nHost: %s\r\nConnection: close\r\nAccept: */*\r\nUser-Agent: DefenderBrowser/0.36\r\n\r\n",
            request->operation == DEFENDER_TLS_OPERATION_HEAD ? "HEAD" : "GET", request->path, request->host);
    }
    if (request_length <= 0 || (size_t)request_length >= sizeof(http_request))
    { status = -90; goto cleanup; }
    if (!write_all_ssl(ssl, http_request, (size_t)request_length, deadline))
    {
        record_failure(result, DEFENDER_TLS_STAGE_WRITE, errno, 0, certificate_result);
        status = deadline_available(deadline) ? -71 : -110;
        goto cleanup;
    }

    while (total < request->output_capacity)
    {
        size_t remaining = request->output_capacity - total;
        read_result = SSL_read(ssl, output + total, remaining > 16384U ? 16384 : (int)remaining);
        if (read_result > 0)
        {
            total += (size_t)read_result;
            if (http_message_complete(output, total, request->operation)) break;
            continue;
        }
        {
            int ssl_error = SSL_get_error(ssl, read_result);
            if (ssl_error == SSL_ERROR_ZERO_RETURN)
            {
                result->peer_closed_cleanly = 1U;
                break;
            }
            if ((ssl_error == SSL_ERROR_WANT_READ || ssl_error == SSL_ERROR_WANT_WRITE) &&
                deadline_available(deadline)) continue;
            record_failure(result, DEFENDER_TLS_STAGE_READ, errno, ssl_error, certificate_result);
            status = deadline_available(deadline)
                ? (ssl_error == SSL_ERROR_SYSCALL && errno != 0 ? -errno : -71)
                : -110;
            goto cleanup;
        }
    }
    result->http_status = (uint32_t)parse_http_status(output, total);
    parse_response_metadata(output, total, result);
    result->response_length = (uint32_t)total;
    result->tls_version = (uint32_t)SSL_version(ssl);
    result->cipher_bits = (uint32_t)SSL_get_cipher_bits(ssl, NULL);
    result->certificate_verified = 1U;
    result->hostname_verified = 1U;
    status = total == 0 ? -61 : 0;
    if (status == 0) result->failure_stage = DEFENDER_TLS_STAGE_NONE;
    else record_failure(result, DEFENDER_TLS_STAGE_HTTP, errno, 0, certificate_result);

cleanup:
    secure_zero(http_request, sizeof(http_request));
    if (ssl != NULL)
    {
        SSL_set_quiet_shutdown(ssl, 1);
        SSL_free(ssl);
    }
    if (descriptor >= 0) close(descriptor);
    if (context != NULL) SSL_CTX_free(context);
    return status;
}

static int defender_mode(void)
{
    struct defender_tls_request *request = (struct defender_tls_request *)(uintptr_t)DEFENDER_TLS_CONTROL_ADDRESS;
    struct defender_tls_result *result = (struct defender_tls_result *)(uintptr_t)(DEFENDER_TLS_CONTROL_ADDRESS + 4096U);
    unsigned char *output = (unsigned char *)(uintptr_t)DEFENDER_TLS_OUTPUT_ADDRESS;
    const unsigned char *ca_bundle = (const unsigned char *)(uintptr_t)DEFENDER_TLS_CA_ADDRESS;
    memset(result, 0, sizeof(*result));
    result->magic = DEFENDER_TLS_RESULT_MAGIC;
    result->abi_version = DEFENDER_TLS_ABI;
    result->status = perform_request(request, ca_bundle, output, result);
    return result->status == 0 ? 0 : 1;
}

int main(void)
{
    return defender_mode();
}
