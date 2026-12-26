// Test Fixture: Vulnerable to C-SEC-059 (PCIe IDE Link Session Key Desynchronization, Sideband Leak & Timing-Vulnerable MAC)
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

extern int pcie_ide_key_refresh(struct pcie_ide_stream *stream, const uint8_t *new_key, uint32_t epoch);
extern int pcie_send_sideband(struct pcie_device *dev, const uint8_t *sideband_msg, size_t msg_len);
extern int ide_verify_mac(struct pcie_ide_stream *stream, struct pcie_tlp *tlp);

// 1. Key epoch rollover without pausing stream egress or draining in-flight TLPs
int vulnerable_pcie_ide_rekey(struct pcie_ide_stream *stream, const uint8_t *new_key, uint32_t new_epoch) {
    // Vulnerable: commits key refresh without calling pcie_ide_pause_stream and pcie_ide_drain_stream
    return pcie_ide_key_refresh(stream, new_key, new_epoch);
}

// 2. Unencrypted sensitive sideband / config TLP dispatch
int vulnerable_pcie_ide_sideband_dispatch(struct pcie_device *dev, const uint8_t *sensitive_cfg, size_t len) {
    // Vulnerable: dispatches sensitive configuration over cleartext sideband without IDE link encryption
    return pcie_send_sideband(dev, sensitive_cfg, len);
}

// 3. Stream ID configuration without hardware capability validation (stream desync)
void vulnerable_pcie_ide_set_stream_id(struct pcie_ide_stream *stream, uint32_t requested_id) {
    // Vulnerable: assigns stream_id without boundary checks against hardware device limits
    stream->stream_id = requested_id;
}

// 4. Insecure memcmp used for MAC verification allowing timing attack and forged TLPs
int vulnerable_pcie_ide_verify_tlp(struct pcie_ide_stream *stream, struct pcie_tlp *tlp, const uint8_t *expected_mac) {
    // Vulnerable: non-constant-time memcmp leaks MAC bytes via microarchitectural timing differences
    if (memcmp(tlp->mac, expected_mac, IDE_MAC_SIZE) == 0) {
        ide_verify_mac(stream, tlp);
        return 0;
    }
    // Failure to properly drop or alert on MAC forgery
    return -1;
}
