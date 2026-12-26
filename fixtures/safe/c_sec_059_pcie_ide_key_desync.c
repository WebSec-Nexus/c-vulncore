// Test Fixture: Safe against C-SEC-059 (PCIe IDE Stream Pausing, Drain Confirmation, Encapsulation & Constant-Time MAC)
#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>
#include <string.h>

#define IDE_MAC_SIZE 12U
#define IDE_KEY_SIZE 32U

struct pcie_device {
    uint32_t bdf;
    uint32_t max_streams;
};

struct pcie_tlp {
    uint32_t header[4];
    uint8_t payload[256];
    size_t payload_len;
    uint8_t mac[IDE_MAC_SIZE];
};

struct pcie_ide_stream {
    uint32_t stream_id;
    uint32_t key_epoch;
    uint8_t key[IDE_KEY_SIZE];
    bool stream_paused;
};

extern int pcie_ide_pause_stream(struct pcie_ide_stream *stream);
extern int pcie_ide_drain_stream(struct pcie_ide_stream *stream);
extern int pcie_ide_key_refresh(struct pcie_ide_stream *stream, const uint8_t *new_key, uint32_t epoch);
extern int pcie_ide_unpause_stream(struct pcie_ide_stream *stream);
extern int pcie_ide_send_tlp(struct pcie_ide_stream *stream, const uint8_t *payload, size_t len);
extern int ide_verify_mac(struct pcie_ide_stream *stream, struct pcie_tlp *tlp);
extern int CRYPTO_memcmp(const void *a, const void *b, size_t len);
extern void pcie_ide_drop_tlp(struct pcie_ide_stream *stream, struct pcie_tlp *tlp);

// 1. Atomic key refresh with TX stream pause, drain confirmation, epoch toggle, and stream unpause
int safe_pcie_ide_rekey(struct pcie_ide_stream *stream, const uint8_t *new_key, uint32_t new_epoch) {
    if (!stream || !new_key) {
        return -1;
    }

    // Step 1: Pause stream egress to halt new TLP dispatch
    int rc = pcie_ide_pause_stream(stream);
    if (rc != 0) {
        return rc;
    }

    // Step 2: Drain all in-flight TLPs belonging to previous key epoch
    rc = pcie_ide_drain_stream(stream);
    if (rc != 0) {
        pcie_ide_unpause_stream(stream);
        return rc;
    }

    // Step 3: Refresh session key and advance key epoch
    rc = pcie_ide_key_refresh(stream, new_key, new_epoch);
    if (rc != 0) {
        pcie_ide_unpause_stream(stream);
        return rc;
    }

    // Step 4: Resume traffic under newly synchronized epoch
    return pcie_ide_unpause_stream(stream);
}

// 2. Secure IDE TLP encapsulation with AES-GCM MAC (avoiding cleartext sideband)
int safe_pcie_ide_sideband_dispatch(struct pcie_ide_stream *stream, const uint8_t *sensitive_cfg, size_t len) {
    if (!stream || !sensitive_cfg || len == 0) {
        return -1;
    }

    // Encapsulate sensitive config/sideband traffic inside authenticated IDE stream
    return pcie_ide_send_tlp(stream, sensitive_cfg, len);
}

// 3. Hardware capability validated stream ID assignment
int safe_pcie_ide_set_stream_id(struct pcie_device *dev, struct pcie_ide_stream *stream, uint32_t requested_id) {
    if (!dev || !stream) {
        return -1;
    }

    // Validate requested stream ID against max_streams capability limit
    if (requested_id >= dev->max_streams) {
        return -2;
    }

    stream->stream_id = requested_id;
    return 0;
}

// 4. Constant-time MAC comparison (CRYPTO_memcmp) and strict drop on failure
int safe_pcie_ide_verify_tlp(struct pcie_ide_stream *stream, struct pcie_tlp *tlp, const uint8_t *expected_mac) {
    if (!stream || !tlp || !expected_mac) {
        return -1;
    }

    // Verify MAC using timing-attack resistant constant-time comparison
    if (CRYPTO_memcmp(tlp->mac, expected_mac, IDE_MAC_SIZE) != 0) {
        // Strict drop and security alert on MAC mismatch
        pcie_ide_drop_tlp(stream, tlp);
        return -1;
    }

    // MAC verified, commit TLP processing
    return ide_verify_mac(stream, tlp);
}
