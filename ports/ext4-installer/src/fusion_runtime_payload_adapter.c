#include "defender_installer_provider.h"
#include <string.h>

/* Checked adapter only: a real provider must supply certified callbacks backed
 * by libext2fs, an independently trusted CMS verifier and a safe SquashFS v4
 * Zstd decoder. No success stubs. An unbound adapter cannot register. */
typedef struct fusion_runtime_payload_host_v1 {
    bool (*verify_signed_source)(uint32_t, const uint8_t*, int32_t, const uint8_t*, int32_t, uint64_t*);
    bool (*install_tree)(int32_t, uint64_t, uint64_t, uint32_t, const uint8_t*, int32_t, const uint8_t*, int32_t);
    bool (*verify_installed_tree)(int32_t, uint64_t, uint64_t, uint32_t, const uint8_t*, int32_t, const uint8_t*, int32_t);
} fusion_runtime_payload_host_v1;

/* Return false rather than offering a provider when any operation is absent. */
bool fusion_runtime_payload_adapter_bind(const fusion_runtime_payload_host_v1 *host,
                                         const uint8_t parent_digest[32],
                                         fusion_runtime_payload_provider_v1 *out) {
    if (!host || !parent_digest || !out || !host->verify_signed_source ||
        !host->install_tree || !host->verify_installed_tree) return false;
    uint8_t nonzero = 0;
    for (size_t i = 0; i < 32; i++) nonzero |= parent_digest[i];
    if (!nonzero) return false;
    memset(out, 0, sizeof(*out));
    out->abi_version = FUSION_RUNTIME_PAYLOAD_PROVIDER_ABI;
    out->structure_bytes = (uint32_t)sizeof(*out);
    memcpy(out->parent_provider_image_sha256, parent_digest, 32);
    out->verify_signed_source = host->verify_signed_source;
    out->install_tree = host->install_tree;
    out->verify_installed_tree = host->verify_installed_tree;
    return true;
}
