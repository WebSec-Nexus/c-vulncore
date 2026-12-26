// Test Fixture: Vulnerable to C-SEC-063 (Multi-Die DICE Attestation Bypass, DMA Aperture Omission & Debug Port Unlock)
#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>

struct ucie_die {
    uint8_t die_id;
    bool link_active;
    uint32_t allowed_dies;
};

extern int ucie_init_die(struct ucie_die *die);
extern int ucie_dma_map(struct ucie_die *die, uint64_t base, size_t len);
extern int jtag_enable_d2d(uint32_t port_id);

// 1. Initializing peer die link without verifying SPDM/DICE measurement chain
int vulnerable_die_attestation_bypass(struct ucie_die *die) {
    // Vulnerable: activates chiplet die interconnect without prior spdm_get_measurements or dice_verify_chain
    return ucie_init_die(die);
}

// 2. Configuring cross-chiplet DMA aperture without Die-ID mask filtering
int vulnerable_dma_aperture_isolation(struct ucie_die *die, uint64_t base, size_t len) {
    // Vulnerable: maps shared chiplet memory aperture without enforcing d2d_aperture_set_allowed_die_mask
    return ucie_dma_map(die, base, len);
}

// 3. Enabling chiplet hardware debug interface (JTAG/DCI) without checking production fuses
int vulnerable_chiplet_debug_unlock(uint32_t port_id) {
    // Vulnerable: unlocks hardware JTAG probe interface without calling is_fuse_blown or checking security lock
    return jtag_enable_d2d(port_id);
}
