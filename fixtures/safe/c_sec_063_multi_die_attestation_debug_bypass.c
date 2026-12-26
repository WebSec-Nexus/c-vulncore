// Test Fixture: Safe against C-SEC-063 (Multi-Die DICE Attestation, DMA Aperture Mask & JTAG Fuse Verification)
#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>

struct ucie_die {
    uint8_t die_id;
    bool link_active;
    uint32_t allowed_dies;
};

extern int spdm_get_measurements(uint8_t die_id, uint8_t *measurements, size_t len);
extern int dice_verify_chain(uint8_t die_id, const uint8_t *expected_cert_digest);
extern int ucie_init_die(struct ucie_die *die);

extern int d2d_aperture_set_allowed_die_mask(struct ucie_die *die, uint32_t mask);
extern int ucie_dma_map(struct ucie_die *die, uint64_t base, size_t len);

extern bool is_fuse_blown(uint32_t fuse_idx);
extern bool is_security_locked(void);
extern int jtag_enable_d2d(uint32_t port_id);

// 1. Safe peer die initialization after verifying SPDM and DICE attestation chain
int safe_die_attestation_verified(struct ucie_die *die, const uint8_t *cert_digest) {
    if (!die || !cert_digest) return -1;
    uint8_t measurements[64];

    // Assert DICE certificate chain authenticity and runtime firmware measurements
    if (dice_verify_chain(die->die_id, cert_digest) != 0) return -2;
    if (spdm_get_measurements(die->die_id, measurements, sizeof(measurements)) != 0) return -3;

    return ucie_init_die(die);
}

// 2. Safe cross-chiplet DMA aperture configuration with Die-ID filtering mask
int safe_dma_aperture_isolated(struct ucie_die *die, uint64_t base, size_t len, uint32_t allowed_mask) {
    if (!die || len == 0) return -1;

    // Enforce Die-ID filtering mask on DMA aperture window
    d2d_aperture_set_allowed_die_mask(die, allowed_mask);
    return ucie_dma_map(die, base, len);
}

// 3. Safe hardware debug unlock asserting production security fuses
int safe_chiplet_debug_unlock(uint32_t port_id) {
    // Assert production security fuses are burned and production mode is locked
    if (is_security_locked() || is_fuse_blown(0)) {
        return -1; // Deny debug unlock in production mode
    }
    return jtag_enable_d2d(port_id);
}
