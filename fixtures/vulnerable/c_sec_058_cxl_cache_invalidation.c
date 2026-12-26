// Test Fixture: Vulnerable to C-SEC-058 (CXL Coherent Memory Cache Invalidation Bypass, Bias Flip Race & Stale Directory Snoop)
#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>
#include <string.h>

#define CXL_CACHE_LINE_SIZE 64U
#define CXL_MAX_CACHE_LINES 1024U

enum cxl_bias_mode {
    CXL_BIAS_HOST = 0,
    CXL_BIAS_DEVICE = 1
};

struct cxl_mem_device {
    void *cxl_mem_base;
    uint32_t in_flight;
    enum cxl_bias_mode bias_mode;
    uint8_t cxl_cache_line[CXL_CACHE_LINE_SIZE];
};

struct cxl_snoop_packet {
    uint64_t tag;
    uint32_t state;
    uint8_t data[CXL_CACHE_LINE_SIZE];
};

extern int cxl_mem_write(struct cxl_mem_device *dev, uint64_t addr, const void *src, size_t len);
extern int cxl_dev_bias_flip(struct cxl_mem_device *dev, enum cxl_bias_mode mode);
extern int cxl_snoop_response(struct cxl_mem_device *dev, struct cxl_snoop_packet *snoop);
extern int cxl_cache_read(struct cxl_mem_device *dev, uint32_t cache_idx, void *out_buf);

// 1. Modifying coherent line via cxl_mem_write without clwb/clflushopt/cxl_cache_invalidate
int vulnerable_cxl_coherent_write(struct cxl_mem_device *dev, uint64_t addr, const uint8_t *val, size_t len) {
    // Vulnerable: modifies coherent memory without issuing post-store clwb or cxl_cache_invalidate
    return cxl_mem_write(dev, addr, val, len);
}

// 2. Direct store to coherent buffer without post-store writeback/invalidation barrier
void vulnerable_cxl_buffer_direct_store(struct cxl_mem_device *dev, uint8_t byte_val) {
    // Vulnerable: direct store to cxl_cache_line without clflushopt or cxl_cache_invalidate
    dev->cxl_cache_line[0] = byte_val;
}

// 3. Bias flip between host and device without waiting for in-flight transaction drain
int vulnerable_cxl_bias_flip_race(struct cxl_mem_device *dev, enum cxl_bias_mode new_mode) {
    // Vulnerable: switches bias mode without calling cxl_drain_transactions(dev) or ensuring in_flight == 0
    return cxl_dev_bias_flip(dev, new_mode);
}

// 4. Stale directory snoop forwarding without back-invalidation
int vulnerable_cxl_snoop_forward(struct cxl_mem_device *dev, struct cxl_snoop_packet *snoop) {
    // Vulnerable: forwards snoop response without calling cxl_back_invalidate(dev, snoop->tag)
    return cxl_snoop_response(dev, snoop);
}

// 5. Speculative load into coherent cache buffer without barrier
int vulnerable_cxl_speculative_cache_read(struct cxl_mem_device *dev, uint32_t cache_idx, uint8_t *out) {
    // Vulnerable: bounds check on dynamic index without CPU speculation fence before reading line
    if (cache_idx < CXL_MAX_CACHE_LINES) {
        return cxl_cache_read(dev, cache_idx, out);
    }
    return -1;
}
