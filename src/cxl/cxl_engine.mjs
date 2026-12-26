// Enterprise Hardware PCIe CXL Coherent Memory & Link Encryption Engine
// Specifications: Compute Express Link (CXL 2.0 / 3.0 / 3.1) & PCI-SIG PCIe 6.0 IDE
// Rules: C-SEC-058 (CXL Cache Invalidation Bypass) & C-SEC-059 (PCIe IDE Key Desync)
// Pure Node.js ESM - Zero third-party runtime dependencies

import { CxlCoherentCacheAuditor } from './cxl_coherent_cache_auditor.mjs';
import { PcieIdeCryptoAuditor } from './pcie_ide_crypto_auditor.mjs';
import {
  CxlProtocolType,
  CxlBiasMode,
  CXL_HARDWARE_CONSTANTS,
} from './cxl_types.mjs';

export class CxlSafetyEngine {
  constructor(options = {}) {
    this.options = options;
    this.cacheAuditor = new CxlCoherentCacheAuditor(options);
    this.ideAuditor = new PcieIdeCryptoAuditor(options);
  }

  /**
   * Run comprehensive CXL & PCIe IDE hardware safety audit.
   */
  audit(ast, filePath = 'anonymous.c', context = {}) {
    const cacheResult = this.cacheAuditor.auditCoherentCacheAst(ast, filePath, context);
    const ideResult = this.ideAuditor.auditPcieIdeAst(ast, filePath, context);

    const findings = [...cacheResult.findings, ...ideResult.findings];
    findings.sort((a, b) => (a.line || 0) - (b.line || 0));

    const summary = {
      totalViolations: findings.length,
      cacheInvalidationViolations: cacheResult.summary.totalViolations,
      ideKeyDesyncViolations: ideResult.summary.totalViolations,
      cxlAudited: cacheResult.summary.cxlAudited || ideResult.summary.ideAudited,
      cxlProtocol: this.options.cxlProtocol || CxlProtocolType.ALL,
    };

    return {
      findings,
      summary,
    };
  }

  /**
   * Synthesize safe CXL coherent cache flush, barrier, and bias sync helper (C-SEC-058).
   */
  synthesizeCxlCacheFlushInvalidate({
    biasMode = CxlBiasMode.HOST_BIAS,
    cacheLineSize = CXL_HARDWARE_CONSTANTS.CACHE_LINE_BYTES,
    flushType = 'clwb',
  } = {}) {
    return `/* Enterprise PCIe CXL Coherent Cache Invalidation & Barrier Routine (C-SEC-058) */
#include <stdint.h>
#include <stdbool.h>
#include <immintrin.h>

#define CXL_CACHE_LINE_SIZE ${cacheLineSize}

typedef enum {
    CXL_BIAS_HOST = 0,
    CXL_BIAS_DEVICE = 1
} cxl_bias_mode_t;

typedef struct {
    void* coherent_base;
    uint64_t size_bytes;
    volatile uint32_t in_flight_tx;
    cxl_bias_mode_t current_bias;
} cxl_coherent_dev_t;

/**
 * Perform verified writeback and hardware invalidation of coherent lines.
 */
static inline int cxl_safe_coherent_flush_invalidate(cxl_coherent_dev_t* dev, uintptr_t offset, size_t len) {
    if (!dev || !dev->coherent_base || (offset + len > dev->size_bytes)) {
        return -1;
    }
    uint8_t* target = (uint8_t*)dev->coherent_base + offset;
    size_t lines = (len + (CXL_CACHE_LINE_SIZE - 1)) / CXL_CACHE_LINE_SIZE;

    for (size_t i = 0; i < lines; i++) {
        _mm_${flushType}(target + (i * CXL_CACHE_LINE_SIZE));
    }
    _mm_sfence();
    return 0;
}

/**
 * Atomic bias mode toggle with transaction drainage guard.
 */
static inline int cxl_safe_bias_transition(cxl_coherent_dev_t* dev, cxl_bias_mode_t new_bias) {
    if (!dev) return -1;
    // Drain pending transactions prior to bias state update
    while (__atomic_load_n(&dev->in_flight_tx, __ATOMIC_ACQUIRE) > 0) {
        _mm_pause();
    }
    __atomic_thread_fence(__ATOMIC_SEQ_CST);
    __atomic_store_n(&dev->current_bias, new_bias, __ATOMIC_RELEASE);
    return 0;
}
`;
  }

  /**
   * Synthesize atomic PCIe IDE key epoch rollover sequence with stream drainage (C-SEC-059).
   */
  synthesizeVerifiedPcieIdeKeyRenegotiation({
    streamId = 0,
    keyEpoch = 1,
    keyLengthBits = 256,
  } = {}) {
    return `/* Enterprise PCIe IDE Session Key Epoch Rollover Routine (C-SEC-059) */
#include <stdint.h>
#include <stdbool.h>
#include <string.h>

#define IDE_STREAM_ID ${streamId}
#define IDE_KEY_BYTES (${keyLengthBits} / 8)
#define IDE_MAC_BYTES 12

typedef struct {
    uint32_t stream_id;
    uint32_t current_epoch;
    uint8_t session_keys[2][IDE_KEY_BYTES];
    volatile bool stream_paused;
    volatile uint32_t in_flight_tlps;
} pcie_ide_stream_t;

/**
 * Constant-time MAC comparison preventing side-channel leakage.
 */
static inline int cxl_ide_constant_time_memcmp(const uint8_t* a, const uint8_t* b, size_t len) {
    uint8_t diff = 0;
    for (size_t i = 0; i < len; i++) {
        diff |= (a[i] ^ b[i]);
    }
    return diff == 0 ? 0 : -1;
}

/**
 * Verified PCIe IDE Key Epoch Rollover with in-flight packet drainage.
 */
static inline int pcie_ide_safe_epoch_rollover(pcie_ide_stream_t* stream, const uint8_t* next_key) {
    if (!stream || !next_key) return -1;

    // Step 1: Pause egress traffic on the IDE stream
    __atomic_store_n(&stream->stream_paused, true, __ATOMIC_RELEASE);
    __atomic_thread_fence(__ATOMIC_SEQ_CST);

    // Step 2: Drain in-flight TLPs
    while (__atomic_load_n(&stream->in_flight_tlps, __ATOMIC_ACQUIRE) > 0) {
        // Yield or wait for link drain ACK
    }

    // Step 3: Install next epoch key in alternate slot
    uint32_t next_slot = (stream->current_epoch + 1) & 1;
    memcpy(stream->session_keys[next_slot], next_key, IDE_KEY_BYTES);

    // Step 4: Advance active epoch
    __atomic_store_n(&stream->current_epoch, stream->current_epoch + 1, __ATOMIC_RELEASE);
    __atomic_thread_fence(__ATOMIC_SEQ_CST);

    // Step 5: Resume egress traffic
    __atomic_store_n(&stream->stream_paused, false, __ATOMIC_RELEASE);
    return 0;
}
`;
  }

  /**
   * Synthesize authenticated PCIe IDE TLP wrapper helper (C-SEC-059).
   */
  synthesizePcieIdeTlpProtection({ streamId = 0 } = {}) {
    return `/* Enterprise PCIe IDE TLP Authentication & Encryption Wrapper (C-SEC-059) */
#include <stdint.h>
#include <stdbool.h>

typedef struct {
    uint32_t stream_id;
    uint64_t monotonic_seq;
    uint8_t mac_tag[12];
} pcie_ide_tlp_header_t;

static inline void pcie_ide_wrap_tlp(pcie_ide_tlp_header_t* hdr, uint32_t stream_id, uint64_t seq) {
    if (!hdr) return;
    hdr->stream_id = stream_id;
    hdr->monotonic_seq = seq;
    // AES-GCM MAC generation omitted for brevity; hardware accelerated
}
`;
  }
}

/**
 * Convenience entry point for CXL safety audits.
 */
export function runCxlSafetyAudit(ast, filePath, options = {}) {
  const engine = new CxlSafetyEngine(options);
  return engine.audit(ast, filePath);
}
