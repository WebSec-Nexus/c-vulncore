// Test Fixture: Safe against C-SEC-062 (UCIe Link Encryption, Epoch Rollover & Replay MAC Verification)
#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>

#define UCIE_FLIT_SIZE 256U
#define UCIE_MAX_FLIT_SEQ 0xFFFFFF00U
#define UCIE_AES_GCM_256 1U

struct ucie_link {
    void *adapter_base;
    uint32_t flit_seq_num;
    uint16_t epoch;
    bool encryption_enabled;
};

struct ucie_flit_hdr {
    uint32_t seq;
    uint8_t payload[UCIE_FLIT_SIZE];
    uint8_t mac[16];
};

extern int d2d_enable_link_encryption(struct ucie_link *link, bool enable);
extern int ucie_send_flit(struct ucie_link *link, const void *data, uint32_t flags);
extern int ucie_key_epoch_rollover(struct ucie_link *link);
extern int ucie_receive_flit(struct ucie_link *link, struct ucie_flit_hdr *flit);
extern int ucie_flit_mac_verify(const struct ucie_flit_hdr *flit);
extern int check_replay_window(struct ucie_link *link, uint32_t seq);
extern void process_chiplet_flit_payload(const uint8_t *payload);

// 1. Safe flit transmission with AES-GCM-256 link encryption enabled
int safe_ucie_authenticated_transmit(struct ucie_link *link, const uint8_t *secret_buffer) {
    if (!link || !secret_buffer) return -1;
    d2d_enable_link_encryption(link, true);
    return ucie_send_flit(link, secret_buffer, UCIE_AES_GCM_256);
}

// 2. Safe flit sequence counter advance with epoch rollover guard
int safe_ucie_rollover_guard(struct ucie_link *link) {
    if (!link) return -1;
    if (link->flit_seq_num >= UCIE_MAX_FLIT_SEQ) {
        if (ucie_key_epoch_rollover(link) != 0) {
            return -2;
        }
        link->flit_seq_num = 0;
    }
    link->flit_seq_num++;
    return 0;
}

// 3. Safe ingress flit processing with MAC authentication tag and replay window check
int safe_ucie_ingress_verified(struct ucie_link *link) {
    if (!link) return -1;
    struct ucie_flit_hdr flit;
    int res = ucie_receive_flit(link, &flit);
    if (res != 0) return res;

    // Check sliding replay window and verify MAC tag
    if (check_replay_window(link, flit.seq) != 0) {
        return -2; // Drop replayed packet
    }
    if (ucie_flit_mac_verify(&flit) != 0) {
        return -3; // Drop forged/corrupted flit
    }

    process_chiplet_flit_payload(flit.payload);
    return 0;
}
