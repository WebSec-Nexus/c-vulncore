// Unified Microarchitectural Speculation & Side-Channel Coordinator Engine
// Zero external runtime dependencies - pure Node.js ESM

import { SpectreV1Auditor } from './spectre_v1_auditor.mjs';
import { CacheTimingAuditor } from './cache_timing_auditor.mjs';

export const SpeculationFindingType = {
  SPECTRE_V1_BOUNDS_BYPASS: 'SPECTRE_V1_BOUNDS_BYPASS',
  CACHE_TIMING_TABLE_LOOKUP: 'CACHE_TIMING_TABLE_LOOKUP',
  SECRET_DEPENDENT_BRANCH: 'SECRET_DEPENDENT_BRANCH',
  SPECULATIVE_STORE_BYPASS: 'SPECULATIVE_STORE_BYPASS',
};

export class SpeculationEngine {
  constructor(options = {}) {
    this.options = options;
    this.spectreV1Auditor = new SpectreV1Auditor(options);
    this.cacheTimingAuditor = new CacheTimingAuditor(options);
  }

  /**
   * Run full microarchitectural speculation static audit across an AST.
   * @param {object} ast
   * @param {string} filePath
   * @param {object} context
   * @returns {{ findings: object[], summary: object }}
   */
  auditSpeculation(ast, filePath = 'anonymous.c', context = {}) {
    const v1Result = this.spectreV1Auditor.auditSpectreV1Ast(ast, filePath, context);
    const ctResult = this.cacheTimingAuditor.auditCacheTimingAst(ast, filePath, context);

    const allFindings = [...v1Result.findings, ...ctResult.findings];

    const summary = {
      checkedFiles: 1,
      spectreV1Gadgets: v1Result.summary.totalGadgets,
      barriersFound: v1Result.summary.barriersFound,
      cacheTimingLeaks: ctResult.summary.cacheTimingLeaks,
      storeBypassLeaks: ctResult.summary.storeBypassLeaks,
      totalViolations: allFindings.length,
    };

    return {
      findings: allFindings,
      summary,
    };
  }

  /**
   * Synthesize a C remediation snippet inserting _mm_lfence() after bounds check.
   * @param {object} finding
   * @returns {string}
   */
  synthesizeLfenceFix(finding) {
    const idx = finding.gadget?.boundCheckVar || 'index';
    const limit = finding.gadget?.boundCheckLimit || 'size';
    return [
      `/* Automated Speculation Barrier Remediation */`,
      `#if defined(__x86_64__) || defined(_M_X64)`,
      `#  include <immintrin.h>`,
      `#  define BARRIER_NOSPEC() _mm_lfence()`,
      `#elif defined(__aarch64__)`,
      `#  define BARRIER_NOSPEC() __asm__ volatile("csdb" ::: "memory")`,
      `#else`,
      `#  define BARRIER_NOSPEC() do {} while (0)`,
      `#endif`,
      ``,
      `if (${idx} < ${limit}) {`,
      `    BARRIER_NOSPEC(); /* Serializes speculative execution */`,
      `    /* ... existing memory operations ... */`,
      `}`,
    ].join('\n');
  }

  /**
   * Synthesize a constant-time table lookup helper in C.
   * @param {string} tableName
   * @param {number} tableSize
   * @returns {string}
   */
  synthesizeConstantTimeHelper(tableName = 'sbox', tableSize = 256) {
    return [
      `/* Constant-Time Cache-Resistant Table Lookup */`,
      `static uint8_t constant_time_${tableName}_lookup(uint8_t index) {`,
      `    uint8_t result = 0;`,
      `    for (size_t i = 0; i < ${tableSize}; i++) {`,
      `        uint8_t mask = -(uint8_t)(i == index);`,
      `        result |= (${tableName}[i] & mask);`,
      `    }`,
      `    return result;`,
      `}`,
    ].join('\n');
  }
}

/**
 * Convenient standalone helper to run speculation audit.
 */
export function runSpeculationAudit(ast, filePath = 'anonymous.c', options = {}) {
  const engine = new SpeculationEngine(options);
  return engine.auditSpeculation(ast, filePath, { options });
}
