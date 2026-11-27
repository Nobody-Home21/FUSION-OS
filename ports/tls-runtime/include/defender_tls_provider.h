#ifndef DEFENDER_TLS_PROVIDER_H
#define DEFENDER_TLS_PROVIDER_H

#include <stdint.h>

#define DEFENDER_TLS_ABI 3U
#define DEFENDER_TLS_REQUEST_MAGIC 0x36524c54U /* TLR6 */
#define DEFENDER_TLS_RESULT_MAGIC  0x36534c54U /* TLS6 */
#define DEFENDER_TLS_CONTROL_ADDRESS 0x0000008003600000ULL
#define DEFENDER_TLS_OUTPUT_ADDRESS  0x0000008003800000ULL
#define DEFENDER_TLS_CA_ADDRESS      0x0000008005000000ULL
#define DEFENDER_TLS_CONTROL_BYTES   (16U * 1024U)
#define DEFENDER_TLS_OUTPUT_BYTES    (16U * 1024U * 1024U)
#define DEFENDER_TLS_CA_BYTES        (512U * 1024U)
#define DEFENDER_TLS_MAX_HOST        253U
#define DEFENDER_TLS_MAX_PATH        2047U

#define DEFENDER_TLS_OPERATION_GET  1U
#define DEFENDER_TLS_OPERATION_HEAD 2U
#define DEFENDER_TLS_FLAG_REQUIRE_TLS13 1U
#define DEFENDER_TLS_FLAG_ALLOW_TLS12   2U
#define DEFENDER_TLS_FLAG_RANGE         4U

#define DEFENDER_TLS_STAGE_NONE          0U
#define DEFENDER_TLS_STAGE_REQUEST       1U
#define DEFENDER_TLS_STAGE_CLOCK         2U
#define DEFENDER_TLS_STAGE_CONTEXT       3U
#define DEFENDER_TLS_STAGE_TRUST_STORE   4U
#define DEFENDER_TLS_STAGE_SOCKET        5U
#define DEFENDER_TLS_STAGE_CONNECT       6U
#define DEFENDER_TLS_STAGE_SSL           7U
#define DEFENDER_TLS_STAGE_HANDSHAKE     8U
#define DEFENDER_TLS_STAGE_CERTIFICATE   9U
#define DEFENDER_TLS_STAGE_WRITE        10U
#define DEFENDER_TLS_STAGE_READ         11U
#define DEFENDER_TLS_STAGE_HTTP         12U

struct defender_tls_request {
    uint32_t magic;
    uint32_t abi_version;
    uint32_t operation;
    uint32_t ipv4_network_order;
    uint32_t port;
    uint32_t flags;
    uint32_t host_length;
    uint32_t path_length;
    uint32_t ca_length;
    uint32_t output_capacity;
    uint32_t timeout_milliseconds;
    uint32_t range_start_low;
    uint32_t range_start_high;
    uint32_t range_end_low;
    uint32_t range_end_high;
    uint32_t reserved;
    char host[256];
    char path[2048];
};

struct defender_tls_result {
    uint32_t magic;
    uint32_t abi_version;
    int32_t status;
    uint32_t http_status;
    uint32_t response_length;
    uint32_t tls_version;
    uint32_t cipher_bits;
    uint32_t certificate_verified;
    uint32_t hostname_verified;
    uint32_t peer_closed_cleanly;
    uint32_t entity_length_low;
    uint32_t entity_length_high;
    uint32_t content_range_start_low;
    uint32_t content_range_start_high;
    uint32_t content_range_end_low;
    uint32_t content_range_end_high;
    uint32_t failure_stage;
    int32_t system_error;
    int32_t ssl_error;
    int32_t verify_result;
    uint32_t openssl_error_low;
    uint32_t openssl_error_high;
    uint32_t wall_clock_low;
    uint32_t wall_clock_high;
};

#endif
