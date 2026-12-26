// Test Fixture: Vulnerable to C-SEC-062 (UCIe Chiplet Link Unencrypted Aperture Transmit & Replay Sequence Exhaustion)
#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>

#define UCIE_FLIT_SIZE 256U
#define UCIE_RAW_UNENCRYPTED 0U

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

extern int ucie_send_flit(struct ucie_link *link, const void *data, uint32_t flags);
extern int ucie_receive_flit(struct ucie_link *link, struct ucie_flit_hdr *flit);
extern void process_chiplet_flit_payload(const uint8_t *payload);

// 1. Unencrypted flit transmission across chiplet interposer boundary
int vulnerable_ucie_unencrypted_transmit(struct ucie_link *link, const uint8_t *secret_buffer) {
    // Vulnerable: transmits flits across UCIe die-to-die aperture without link encryption enabled
    return ucie_send_flit(link, secret_buffer, UCIE_RAW_UNENCRYPTED);
}

// 2. Flit sequence counter increment without epoch rollover threshold check
int vulnerable_ucie_rollover_exhaustion(struct ucie_link *link) {
    // Vulnerable: advances flit sequence number without verifying rollover threshold or invoking re-key
    link->flit_seq_num++;
    return 0;
}

// 3. Ingress flit processing without verifying MAC authentication tag
int vulnerable_ucie_flit_mac_bypass(struct ucie_link *link) {
    struct ucie_flit_hdr flit;
    // Vulnerable: receives flit and processes payload without calling ucie_flit_mac_verify or checking replay window
    int res = ucie_receive_flit(link, &flit);
    if (res == 0) {
        process_chiplet_flit_payload(flit.payload);
    }
    return res;
}
