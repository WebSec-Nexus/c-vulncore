// Unified Enclave Transient Execution & Controlled-Channel Side-Channel Coordinator
// Intel SGX, Open Enclave, and ARM TrustZone Memory Isolation & World Switch Engine
// Pure Node.js ESM - Zero third-party runtime dependencies

import { AepControlledChannelAuditor, EnclaveAepFindingType, EnclaveModelType } from './aep_controlled_channel_auditor.mjs';
import { TrustzoneTransitionAuditor, TrustzoneFindingType } from './trustzone_transition_auditor.mjs';

export class EnclaveSafetyEngine {
  constructor(options = {}) {
    this.options = options;
    this.aepAuditor = new AepControlledChannelAuditor(options);
    this.trustzoneAuditor = new TrustzoneTransitionAuditor(options);
  }

  /**
   * Run comprehensive Enclave Transient Execution & Controlled-Channel Side-Channel audit.
   * @param {object} ast
   * @param {string} filePath
   * @param {object} context
   * @returns {{ findings: object[], summary: object, enclaveModel: string }}
   */
  runEnclaveAudit(ast, filePath = 'anonymous.c', context = {}) {
    const aepRes = this.aepAuditor.auditAepControlledChannelAst(ast, filePath, context);
    const tzRes = this.trustzoneAuditor.auditTrustzoneTransitionAst(ast, filePath, context);

    const findings = [...aepRes.findings, ...tzRes.findings];
    const enclaveModel = this.detectEnclaveModel(context.source || '', ast, filePath);

    return {
      findings,
      summary: {
        totalEnclaveViolations: findings.length,
        aepViolations: aepRes.summary.totalAepViolations,
        trustzoneViolations: tzRes.summary.totalTrustzoneViolations,
        secretBranchViolations: aepRes.summary.secretBranchViolations,
        secretTableViolations: aepRes.summary.secretTableViolations,
        unmaskedAepViolations: aepRes.summary.unmaskedAepViolations,
        unalignedPageCrossingViolations: aepRes.summary.unalignedPageCrossingViolations,
        unscrubbedRegisterViolations: tzRes.summary.unscrubbedRegisterViolations,
        unvalidatedSmcPointerViolations: tzRes.summary.unvalidatedSmcPointerViolations,
        worldStateDesyncViolations: tzRes.summary.worldStateDesyncViolations,
        enclaveModel,
      },
      enclaveModel,
    };
  }

  /**
   * Classify target enclave architecture from source tokens and identifiers.
   * @param {string} source
   * @param {object} ast
   * @param {string} filePath
   * @returns {string}
   */
  detectEnclaveModel(source = '', ast = null, filePath = '') {
    const text = (source + ' ' + filePath).toLowerCase();
    const hasSgx = /sgx|intel|enclave_entry|aep|sgx_trts/i.test(text);
    const hasTrustzone = /trustzone|optee|smc|secure_monitor|tz_/i.test(text);
    const hasOpenEnclave = /openenclave|oe_/i.test(text);

    if (hasSgx && hasTrustzone) return EnclaveModelType.HYBRID;
    if (hasOpenEnclave) return EnclaveModelType.OPEN_ENCLAVE;
    if (hasSgx) return EnclaveModelType.INTEL_SGX;
    if (hasTrustzone) return EnclaveModelType.ARM_TRUSTZONE;
    return EnclaveModelType.GENERIC;
  }

  /**
   * Synthesize C constant-time oblivious lookup helper for eliminating page-fault side-channels.
   * @returns {string}
   */
  synthesizeObliviousLookup() {
    return [
      '// c-vulncore: Synthesized Constant-Time Oblivious Array Lookup',
      '// Eliminates 4KB page fault telemetry & controlled-channel side-channels (C-SEC-034)',
      '#include <stdint.h>',
      '#include <stddef.h>',
      '',
      'static inline uint32_t enclave_oblivious_lookup_32(const uint32_t *table, size_t count, size_t secret_idx) {',
      '    uint32_t result = 0;',
      '    for (size_t i = 0; i < count; i++) {',
      '        // Branchless mask: 0xFFFFFFFF if (i == secret_idx), else 0x00000000',
      '        uint32_t mask = (uint32_t)(-(int)(i == secret_idx));',
      '        result |= (table[i] & mask);',
      '    }',
      '    return result;',
      '}',
    ].join('\n');
  }

  /**
   * Synthesize ARM TrustZone secure world register scrubber macro prior to world switch.
   * @returns {string}
   */
  synthesizeRegisterScrubber() {
    return [
      '// c-vulncore: Synthesized ARM TrustZone Register Scrubber',
      '// Zeroizes general-purpose registers to prevent register remnant leakage (C-SEC-035)',
      '#include <stdint.h>',
      '#include <stddef.h>',
      '',
      'static inline void trustzone_scrub_and_return(void *reg_frame, size_t frame_size) {',
      '    if (reg_frame && frame_size > 0) {',
      '        volatile uint8_t *p = (volatile uint8_t *)reg_frame;',
      '        while (frame_size--) *p++ = 0;',
      '        __asm__ volatile("dsb sy; isb" ::: "memory");',
      '    }',
      '}',
    ].join('\n');
  }

  /**
   * Synthesize TrustZone Non-Secure memory pointer validator against confused deputy attacks.
   * @returns {string}
   */
  synthesizeNsBufferValidator() {
    return [
      '// c-vulncore: Synthesized TrustZone Non-Secure Memory Range Validator',
      '// Prevents Confused Deputy attacks by verifying buffers reside outside Secure RAM (C-SEC-035)',
      '#include <stdint.h>',
      '#include <stddef.h>',
      '',
      'static inline int trustzone_validate_ns_buffer(const void *ptr, size_t len, uintptr_t sec_start, uintptr_t sec_end) {',
      '    uintptr_t start = (uintptr_t)ptr;',
      '    uintptr_t end = start + len;',
      '    if (end < start) return 0; // Integer overflow wrap-around',
      '    // Assert buffer does not overlap Secure World RAM range',
      '    if ((start >= sec_start && start < sec_end) || (end > sec_start && end <= sec_end)) {',
      '        return 0; // Overlaps protected Secure RAM',
      '    }',
      '    return 1; // Valid Normal World buffer',
      '}',
    ].join('\n');
  }
}

/**
 * Convenience helper to run full Enclave Safety Audit.
 * @param {object} ast
 * @param {string} filePath
 * @param {object} options
 * @returns {object}
 */
export function runEnclaveSafetyAudit(ast, filePath = 'anonymous.c', options = {}) {
  const engine = new EnclaveSafetyEngine(options);
  return engine.runEnclaveAudit(ast, filePath, { source: options.source || '', options });
}
