// Unified Cryptographic Safety & Fault Injection Coordinator Engine
// Pure Node.js ESM - Zero third-party runtime dependencies

import { ConstantTimeAuditor } from './constant_time_auditor.mjs';
import { FaultInjectionAuditor } from './fault_injection_auditor.mjs';

export class CryptoSafetyEngine {
  constructor(options = {}) {
    this.options = options;
    this.constantTimeAuditor = new ConstantTimeAuditor(options);
    this.faultInjectionAuditor = new FaultInjectionAuditor(options);
  }

  /**
   * Run comprehensive cryptographic constant-time and fault injection audits.
   * @param {object} ast
   * @param {string} filePath
   * @param {object} context
   * @returns {{ findings: object[], summary: object, dfaSimulation: object }}
   */
  runCryptoAudit(ast, filePath = 'anonymous.c', context = {}) {
    const ctRes = this.constantTimeAuditor.auditConstantTimeAst(ast, filePath, context);
    const fiRes = this.faultInjectionAuditor.auditFaultInjectionAst(ast, filePath, context);

    const findings = [...ctRes.findings, ...fiRes.findings];

    return {
      findings,
      summary: {
        totalCryptoViolations: findings.length,
        constantTimeLeaks: ctRes.summary.totalTimingViolations,
        insecureMemcmpCount: ctRes.summary.insecureMemcmpCount,
        timingLoopsCount: ctRes.summary.timingLoopsCount,
        secretBranchCount: ctRes.summary.secretBranchCount,
        secretArithmeticCount: ctRes.summary.secretArithmeticCount,
        faultInjectionViolations: fiRes.summary.totalFaultViolations,
        singleCheckGatesCount: fiRes.summary.singleCheckGatesCount,
        singleBitFlagsCount: fiRes.summary.singleBitFlagsCount,
        unhardenedLoopsCount: fiRes.summary.unhardenedLoopsCount,
        rsaCrtUnverifiedCount: fiRes.summary.rsaCrtUnverifiedCount,
      },
      dfaSimulation: fiRes.dfaSimulation,
    };
  }

  /**
   * Synthesize safe compilable C constant-time memory comparison function.
   */
  synthesizeConstantTimeMemcmp() {
    return [
      `/* Automated Constant-Time Memory Comparison Primitive */`,
      `#include <stddef.h>`,
      `#include <stdint.h>`,
      ``,
      `int c_vulncore_constant_time_memcmp(const void *a, const void *b, size_t n) {`,
      `    const volatile uint8_t *pa = (const volatile uint8_t *)a;`,
      `    const volatile uint8_t *pb = (const volatile uint8_t *)b;`,
      `    volatile uint8_t diff = 0;`,
      `    for (size_t i = 0; i < n; i++) {`,
      `        diff |= (pa[i] ^ pb[i]);`,
      `    }`,
      `    return (int)diff; /* Returns 0 if identical, non-zero if divergent */`,
      `}`,
    ].join('\n');
  }

  /**
   * Synthesize fault injection resilient double-check pattern with bitwise parity.
   */
  synthesizeDoubleCheckGuard(conditionExpr = 'check_credentials() == 0', actionBlock = 'grant_access();') {
    return [
      `/* Fault-Hardened Dual Verification with Bitwise Parity */`,
      `volatile uint32_t __tok1 = (${conditionExpr});`,
      `volatile uint32_t __tok2 = (${conditionExpr});`,
      `if ((__tok1 == 1) && (__tok2 == 1) && ((__tok1 ^ __tok2) == 0)) {`,
      `    ${actionBlock}`,
      `} else {`,
      `    /* Glitch detected: skip instruction or register flip intercepted */`,
      `    abort();`,
      `}`,
    ].join('\n');
  }

  /**
   * Synthesize multi-bit Hamming distance state pattern constants.
   */
  synthesizeHammingStatePattern(stateName = 'AUTH') {
    return [
      `/* Multi-bit Hamming State Encoding (Hamming Distance = 16) */`,
      `#define STATE_${stateName}_GRANTED 0x5A5A5A5AU`,
      `#define STATE_${stateName}_DENIED  0xA5A5A5A5U`,
      ``,
      `volatile uint32_t current_${stateName.toLowerCase()}_state = STATE_${stateName}_DENIED;`,
    ].join('\n');
  }

  /**
   * Synthesize RSA-CRT Bellcore fault verification counter-check.
   */
  synthesizeRsaCrtVerification(sigVar = 'sig', msgVar = 'msg', pubKeyVar = 'pub_key') {
    return [
      `/* RSA-CRT Bellcore Glitch Protection: Verify Signature Before Output */`,
      `if (rsa_public_verify(${sigVar}, ${msgVar}, ${pubKeyVar}) != 0) {`,
      `    /* Glitch detected during CRT modular exponentiation: wipe and abort */`,
      `    explicit_bzero(${sigVar}, sizeof(${sigVar}));`,
      `    return -1;`,
      `}`,
    ].join('\n');
  }
}

/**
 * Convenient standalone execution helper.
 */
export function runCryptoSafetyAudit(ast, filePath, context = {}, options = {}) {
  const engine = new CryptoSafetyEngine(options);
  return engine.runCryptoAudit(ast, filePath, context);
}
