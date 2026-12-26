// Unified Hypervisor-Level Confidential Computing & Enclave Isolation Coordinator
// AMD SEV-SNP, Intel TDX, and ARM CCA Memory Isolation, Remote Attestation,
// Page Fault Invariants & Hypervisor GPA Aliasing Engine
// Pure Node.js ESM - Zero third-party runtime dependencies

import { PageStateAuditor, PageStateFindingType, EnclaveArchType } from './page_state_auditor.mjs';
import { AttestationAuditor, AttestationFindingType } from './attestation_auditor.mjs';
import { MemoryCloakingAuditor, MemoryCloakingFindingType } from './memory_cloaking_auditor.mjs';
import { GpaAliasingAuditor, GpaAliasingFindingType } from './gpa_aliasing_auditor.mjs';

export class ConfidentialSafetyEngine {
  constructor(options = {}) {
    this.options = options;
    this.pageStateAuditor = new PageStateAuditor(options);
    this.attestationAuditor = new AttestationAuditor(options);
    this.memoryCloakingAuditor = new MemoryCloakingAuditor(options);
    this.gpaAliasingAuditor = new GpaAliasingAuditor(options);
  }

  /**
   * Run comprehensive hypervisor-level confidential computing audits.
   * @param {object} ast
   * @param {string} filePath
   * @param {object} context
   * @returns {{ findings: object[], summary: object, enclaveArch: string }}
   */
  runConfidentialAudit(ast, filePath = 'anonymous.c', context = {}) {
    const pageRes = this.pageStateAuditor.auditPageStateAst(ast, filePath, context);
    const attRes = this.attestationAuditor.auditAttestationAst(ast, filePath, context);
    const cloakingRes = this.memoryCloakingAuditor.auditMemoryCloakingAst(ast, filePath, context);
    const gpaRes = this.gpaAliasingAuditor.auditGpaAliasingAst(ast, filePath, context);

    const findings = [
      ...pageRes.findings,
      ...attRes.findings,
      ...cloakingRes.findings,
      ...gpaRes.findings,
    ];
    const enclaveArch = this.detectEnclaveArch(context.source || '', ast, filePath);

    return {
      findings,
      summary: {
        totalConfidentialViolations: findings.length,
        pageStateViolations: pageRes.summary.totalPageStateViolations,
        attestationViolations: attRes.summary.totalAttestationViolations,
        memoryCloakingViolations: cloakingRes.summary.totalMemoryCloakingViolations,
        gpaAliasingViolations: gpaRes.summary.totalGpaAliasingViolations,
        sevSnpViolations: pageRes.summary.sevSnpViolations,
        tdxViolations: pageRes.summary.tdxViolations,
        ccaViolations: pageRes.summary.ccaViolations,
        boundaryViolations: pageRes.summary.boundaryViolations,
        staticNonceViolations: attRes.summary.staticNonceViolations,
        uncheckedStatusViolations: attRes.summary.uncheckedStatusViolations,
        unverifiedMeasurementViolations: attRes.summary.unverifiedMeasurementViolations,
        missingCertViolations: attRes.summary.missingCertViolations,
        pfInvariantViolations: cloakingRes.summary.pfInvariantViolations,
        unvalidatedTransitionViolations: cloakingRes.summary.unvalidatedTransitionViolations,
        cloakingRemapViolations: cloakingRes.summary.cloakingRemapViolations,
        registerLeakViolations: cloakingRes.summary.registerLeakViolations,
        multiMappingViolations: gpaRes.summary.multiMappingViolations,
        pageSizeDesyncViolations: gpaRes.summary.pageSizeDesyncViolations,
        sharedBitMaskViolations: gpaRes.summary.sharedBitMaskViolations,
        doubleAcceptViolations: gpaRes.summary.doubleAcceptViolations,
      },
      enclaveArch,
    };
  }

  /**
   * Classify target confidential computing architecture from source cues and file context.
   * @param {string} source
   * @param {object} ast
   * @param {string} filePath
   * @returns {string}
   */
  detectEnclaveArch(source = '', ast = null, filePath = '') {
    const text = (source + ' ' + filePath).toLowerCase();
    const hasSnp = /sev|snp|pvalidate|rmp/i.test(text);
    const hasTdx = /tdx|tdg|tdcall|mrtd/i.test(text);
    const hasCca = /cca|realm|rsi|ripas/i.test(text);

    const matches = [hasSnp, hasTdx, hasCca].filter(Boolean).length;
    if (matches > 1) return EnclaveArchType.HYBRID;
    if (hasSnp) return EnclaveArchType.SEV_SNP;
    if (hasTdx) return EnclaveArchType.INTEL_TDX;
    if (hasCca) return EnclaveArchType.ARM_CCA;
    return EnclaveArchType.GENERIC;
  }

  /**
   * Synthesize AMD SEV-SNP PVALIDATE guard with return status check.
   */
  synthesizePvalidateGuard(vaddr = 'vaddr', pfn = 'pfn') {
    return [
      `/* AMD SEV-SNP PVALIDATE Instruction Guard with Return Status Validation */`,
      `#include <asm/sev.h>`,
      ``,
      `int pval_rc = pvalidate((unsigned long)(${vaddr}), RMP_PG_SIZE_4K, 1);`,
      `if (pval_rc != 0) {`,
      `    /* RMP page state validation failure: halt guest to prevent unauthorized memory execution */`,
      `    sev_snp_terminate(SNP_TERM_REASON_PVALIDATE_FAILED);`,
      `}`,
    ].join('\n');
  }

  /**
   * Synthesize Intel TDX Memory Page Acceptance Loop.
   */
  synthesizeTdxPageAccept(gpa = 'gpa', count = 'num_pages') {
    return [
      `/* Intel TDX Private Memory Page Acceptance Loop with Status Assertion */`,
      `#include <asm/tdx.h>`,
      ``,
      `for (size_t i = 0; i < (${count}); i++) {`,
      `    uint64_t target_gpa = ((uint64_t)(${gpa})) + (i * PAGE_SIZE);`,
      `    uint64_t accept_rc = tdg_mem_page_accept(target_gpa);`,
      `    if (accept_rc != TDX_SUCCESS) {`,
      `        /* TDX accept failure: unaccepted private pages trigger immediate #VE fault */`,
      `        tdx_panic_halt("TDG_MEM_PAGE_ACCEPT failed", accept_rc);`,
      `    }`,
      `}`,
    ].join('\n');
  }

  /**
   * Synthesize cryptographically secure fresh attestation nonce generator.
   */
  synthesizeAttestationNonceValidator(reportDataVar = 'report_data') {
    return [
      `/* Cryptographically Fresh Attestation Nonce Generator & Replay Defense */`,
      `#include <sys/random.h>`,
      `#include <string.h>`,
      ``,
      `uint8_t fresh_nonce[64];`,
      `if (getrandom(fresh_nonce, sizeof(fresh_nonce), 0) != sizeof(fresh_nonce)) {`,
      `    /* Insufficient system entropy for fresh attestation quote */`,
      `    return -1;`,
      `}`,
      `memcpy(${reportDataVar}, fresh_nonce, sizeof(fresh_nonce));`,
    ].join('\n');
  }

  /**
   * Synthesize Enclave Shared Bounce Buffer for Hypervisor I/O.
   */
  synthesizeSharedBounceBuffer(privBuf = 'priv_buf', size = 'buf_len') {
    return [
      `/* Enclave Boundary Isolation: Shared Bounce Buffer for Host Hypervisor I/O */`,
      `#include <linux/swiotlb.h>`,
      `#include <string.h>`,
      ``,
      `void *shared_bounce = swiotlb_alloc_shared_buffer(${size});`,
      `if (!shared_bounce) {`,
      `    return -ENOMEM;`,
      `}`,
      `/* Copy confidential plaintext to decrypted host-accessible memory */`,
      `memcpy(shared_bounce, ${privBuf}, ${size});`,
    ].join('\n');
  }

  /**
   * Synthesize constant-time measurement verification against golden baseline.
   */
  synthesizeMeasurementVerification(reportVar = 'report', goldenVar = 'golden_measurement') {
    return [
      `/* Constant-Time Enclave Measurement Verification Against Golden Baseline */`,
      `#include <openssl/crypto.h>`,
      ``,
      `if (CRYPTO_memcmp(${reportVar}->measurement, ${goldenVar}, sizeof(${goldenVar})) != 0) {`,
      `    /* Golden baseline measurement mismatch: untrusted enclave or rogue host detected */`,
      `    return -EACCES;`,
      `}`,
    ].join('\n');
  }

  /**
   * Synthesize Enclave Page Fault Invariant Guard with bounds checking and register scrubbing.
   */
  synthesizeEnclavePageFaultGuard(gpaVar = 'fault_gpa') {
    return [
      `/* Enclave Page Fault Invariant Guard & Register Scrubbing */`,
      `#include <asm/enclave.h>`,
      ``,
      `if (!is_valid_private_gpa(${gpaVar})) {`,
      `    /* Out-of-bounds fault GPA: abort to mitigate hypervisor memory cloaking */`,
      `    enclave_panic_halt("Invalid private GPA in page fault handler", ${gpaVar});`,
      `}`,
      `if (!rmp_check_validated(${gpaVar})) {`,
      `    enclave_panic_halt("Unvalidated RMP page state on fault access", ${gpaVar});`,
      `}`,
      `/* Scrub scratch registers before exit */`,
      `memzero_explicit(&pt_regs, sizeof(pt_regs));`,
    ].join('\n');
  }

  /**
   * Synthesize dynamic physical bits GPA shared-mask calculation.
   */
  synthesizeGpaSharedBitMask(gpaVar = 'gpa') {
    return [
      `/* Dynamic Host CPU Physical Bits GPA Shared-Bit Derivation */`,
      `#include <asm/cpufeatures.h>`,
      ``,
      `uint32_t phys_bits = boot_cpu_data.x86_phys_bits;`,
      `uint64_t tdx_shared_mask = (1ULL << (phys_bits - 1));`,
      `uint64_t shared_gpa = (${gpaVar}) | tdx_shared_mask;`,
      `uint64_t private_gpa = (${gpaVar}) & ~tdx_shared_mask;`,
    ].join('\n');
  }
}

/**
 * Convenient standalone execution helper.
 */
export function runConfidentialSafetyAudit(ast, filePath, context = {}, options = {}) {
  const engine = new ConfidentialSafetyEngine(options);
  return engine.runConfidentialAudit(ast, filePath, context);
}
