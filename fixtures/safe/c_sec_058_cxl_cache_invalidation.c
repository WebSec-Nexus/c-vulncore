// Test Fixture: Safe against C-SEC-058 (CXL Coherent Memory Cache Flush, Synchronized Bias Flip, Back-Invalidation & Speculation Barrier)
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
    volatile uint32_t in_flight;
    enum cxl_bias_mode bias_mode;
    uint8_t cxl_cache_line[CXL_CACHE_LINE_SIZE];
};

struct cxl_snoop_packet {
    uint64_t tag;
    uint32_t state;
    uint8_t data[CXL_CACHE_LINE_SIZE];
};

extern int cxl_mem_write(struct cxl_mem_device *dev, uint64_t addr, const void *src, size_t len);
extern void clwb(const void *addr);
extern void sfence(void);
extern int cxl_cache_invalidate(struct cxl_mem_device *dev, uint64_t addr, size_t len);
extern int cxl_drain_transactions(struct cxl_mem_device *dev);
extern int cxl_dev_bias_flip(struct cxl_mem_device *dev, enum cxl_bias_mode mode);
extern int cxl_back_invalidate(struct cxl_mem_device *dev, uint64_t tag);
extern int cxl_snoop_response(struct cxl_mem_device *dev, struct cxl_snoop_packet *snoop);
extern void lfence(void);
extern int cxl_cache_read(struct cxl_mem_device *dev, uint32_t cache_idx, void *out_buf);

// 1. Safe coherent memory modification with clwb, sfence, and cxl_cache_invalidate
int safe_cxl_coherent_write(struct cxl_mem_device *dev, uint64_t addr, const uint8_t *val, size_t len) {
    if (!dev || !val) {
        return -1;
    }
    int rc = cxl_mem_write(dev, addr, val, len);
    if (rc != 0) {
        return rc;
    }
    // Writeback modified line to persist coherence across CXL link
    clwb((const void *)(uintptr_t)addr);
    // Store fence to serialize memory transactions
    sfence();
    // Invalidate peer/device cache lines to prevent stale reads
    return cxl_cache_invalidate(dev, addr, len);
}

// 2. Safe direct store to coherent buffer with clwb and cxl_cache_invalidate
void safe_cxl_buffer_direct_store(struct cxl_mem_device *dev, uint8_t byte_val) {
    if (!dev) {
        return;
    }
    dev->cxl_cache_line[0] = byte_val;
    clwb((const void *)dev->cxl_cache_line);
    sfence();
    cxl_cache_invalidate(dev, (uint64_t)(uintptr_t)dev->cxl_cache_line, CXL_CACHE_LINE_SIZE);
}

// 3. Safe bias flip with transaction synchronization and in-flight request drainage
int safe_cxl_bias_flip(struct cxl_mem_device *dev, enum cxl_bias_mode new_mode) {
    if (!dev) {
        return -1;
    }
    // Drain all in-flight CXL.mem / CXL.cache transactions before toggling bias
    int rc = cxl_drain_transactions(dev);
    if (rc != 0 || dev->in_flight != 0U) {
        return -2;
    }
    // Safely commit bias flip once pipeline is quiesced
    return cxl_dev_bias_flip(dev, new_mode);
}

// 4. Safe directory snoop handling with pre-response back-invalidation
int safe_cxl_snoop_forward(struct cxl_mem_device *dev, struct cxl_snoop_packet *snoop) {
    if (!dev || !snoop) {
        return -1;
    }
    // Invalidate local cache tag prior to forwarding snoop response
    int rc = cxl_back_invalidate(dev, snoop->tag);
    if (rc != 0) {
        return rc;
    }
    return cxl_snoop_response(dev, snoop);
}

// 5. Safe coherent cache read with bounds check and speculation barrier
int safe_cxl_speculative_cache_read(struct cxl_mem_device *dev, uint32_t cache_idx, uint8_t *out) {
    if (!dev || !out) {
        return -1;
    }
    if (cache_idx < CXL_MAX_CACHE_LINES) {
        // Speculation fence prevents out-of-order execution past bounds check
        lfence();
        return cxl_cache_read(dev, cache_idx, out);
    }
    return -1;
}
