// Enterprise Hardware Enclave Page Fault Invariant & Memory Cloaking Auditor
// Intel TDX, AMD SEV-SNP, and ARM CCA Enclave Page Fault & Memory Cloaking Analysis
// CWE-119: Improper Restriction of Operations within the Bounds of a Memory Buffer
// CWE-668: Exposure of Resource to Wrong Sphere
// CWE-1037: Processor Operation after Speculative Execution / Microarchitectural Hazard
// OWASP: A04:2026 - Insecure Design & A05:2026 - Security Misconfiguration
// Pure Node.js ESM - Zero third-party runtime dependencies

import { walk } from '../core/c_ast_parser.mjs';
import { EnclaveArchType } from './page_state_auditor.mjs';

/**
 * Memory cloaking and page fault invariant finding types.
 */
export const MemoryCloakingFindingType = {
  ENCLAVE_PAGE_FAULT_INVARIANT_VIOLATION: 'ENCLAVE_PAGE_FAULT_INVARIANT_VIOLATION',
  UNVALIDATED_PAGE_STATE_TRANSITION: 'UNVALIDATED_PAGE_STATE_TRANSITION',
  HYPERVISOR_MEMORY_CLOAKING_REMAP: 'HYPERVISOR_MEMORY_CLOAKING_REMAP',
  UNENCRYPTED_PAGE_FAULT_REGISTER_LEAK: 'UNENCRYPTED_PAGE_FAULT_REGISTER_LEAK',
};

/**
 * Known enclave / confidential VM exception & page fault handler names.
 */
const PAGE_FAULT_HANDLER_NAMES = new Set([
  'vc_handle_page_fault',
  'early_vc_handler',
  'sev_es_ghcb_vc_handler',
  'tdx_handle_ve',
  'tdx_handle_virtual_exception',
  'cca_realm_sync_abort',
  'cca_handle_stage2_abort',
  'handle_enclave_page_fault',
  'enclave_pf_dispatcher',
  'handle_guest_page_fault',
  'ghcb_page_fault_handler',
]);

/**
 * Dynamic page conversion / re-encryption functions.
 */
const PAGE_CONVERSION_FUNCS = new Set([
  'set_memory_decrypted',
  'set_memory_encrypted',
  'snp_set_memory_shared',
  'snp_set_memory_private',
  'tdx_enc_status_change',
  'cca_set_memory_shared',
  'cca_set_memory_private',
  'mark_pages_shared',
  'mark_pages_private',
]);

/**
 * Helper to extract identifier name from AST expression.
 */
function extractIdentifier(node) {
  if (!node) return null;
  if (node.type === 'Identifier') return node.name;
  if (node.type === 'MemberExpression') {
    const obj = extractIdentifier(node.object);
    const prop = extractIdentifier(node.property);
    return obj && prop ? `${obj}.${prop}` : prop || obj;
  }
  if (node.type === 'UnaryExpression') {
    return extractIdentifier(node.argument);
  }
  if (node.type === 'CastExpression') {
    return extractIdentifier(node.expression);
  }
  return null;
}

/**
 * Extract all identifiers from an AST subtree.
 */
function extractAllIdentifiers(node) {
  const ids = new Set();
  if (!node) return ids;
  walk(node, {
    enter(child) {
      if (child.type === 'Identifier' && child.name) {
        ids.add(child.name);
      }
    },
  });
  return ids;
}

export class MemoryCloakingAuditor {
  constructor(options = {}) {
    this.options = options;
  }

  /**
   * Audit AST for hardware enclave page fault invariant and memory cloaking vulnerabilities.
   * @param {object} ast
   * @param {string} filePath
   * @param {object} context
   * @returns {{ findings: object[], summary: object }}
   */
  auditMemoryCloakingAst(ast, filePath = 'anonymous.c', context = {}) {
    const findings = [];
    let pfInvariantViolations = 0;
    let unvalidatedTransitionViolations = 0;
    let cloakingRemapViolations = 0;
    let registerLeakViolations = 0;

    if (!ast || !ast.body) {
      return {
        findings,
        summary: {
          totalMemoryCloakingViolations: 0,
          pfInvariantViolations: 0,
          unvalidatedTransitionViolations: 0,
          cloakingRemapViolations: 0,
          registerLeakViolations: 0,
        },
      };
    }

    const functions = ast.body.filter((n) => n.type === 'FunctionDeclaration');

    for (const fn of functions) {
      const fnName = fn.name || (fn.declarator && fn.declarator.name) || '';
      const fnLower = fnName.toLowerCase();
      const fnLine = fn.line || 1;
      const isPfHandler = PAGE_FAULT_HANDLER_NAMES.has(fnName) ||
        fnLower.includes('page_fault') ||
        fnLower.includes('handle_ve') ||
        fnLower.includes('vc_handler') ||
        fnLower.includes('realm_sync_abort');

      if (isPfHandler && fn.body) {
        // Audit 1: Enclave Page Fault Invariant Verification (bounds checking & RMP validation)
        const hasBoundsCheck = this._fnContainsBoundsCheck(fn.body);
        const hasRmpOrTdxValidation = this._fnContainsValidationCheck(fn.body);

        if (!hasBoundsCheck || !hasRmpOrTdxValidation) {
          findings.push({
            ruleId: 'C-SEC-050',
            title: 'Confidential Enclave Memory Cloaking Hazard & Page Fault Invariant Violation',
            file: filePath,
            line: fnLine,
            column: fn.column || 1,
            cwe: 'CWE-119',
            owasp: 'A04:2026 - Insecure Design',
            severity: 'HIGH',
            findingType: MemoryCloakingFindingType.ENCLAVE_PAGE_FAULT_INVARIANT_VIOLATION,
            message: `Confidential page fault handler '${fnName}' handles faulting GPA without verifying private memory bounds and RMP/SEPT validated state, exposing guest to hypervisor-induced memory cloaking.`,
            recommendation: `Verify that faulting GPA falls within valid private guest address space and assert RMP/TDX validated page state before servicing exception.`,
          });
          pfInvariantViolations++;
        }

        // Audit 2: Register Sanitization / Leak in Page Fault Handler Exit
        const hasRegisterScrub = this._fnContainsRegisterScrub(fn.body);
        const hasHypervisorExit = this._fnContainsHypervisorExit(fn.body);
        if (hasHypervisorExit && !hasRegisterScrub) {
          findings.push({
            ruleId: 'C-SEC-050',
            title: 'Unscrubbed Architectural Register Leak in Enclave Exception Exit',
            file: filePath,
            line: fnLine,
            column: fn.column || 1,
            cwe: 'CWE-668',
            owasp: 'A05:2026 - Security Misconfiguration',
            severity: 'MEDIUM',
            findingType: MemoryCloakingFindingType.UNENCRYPTED_PAGE_FAULT_REGISTER_LEAK,
            message: `Confidential exception exit in '${fnName}' returns control to untrusted hypervisor without scrubbing sensitive architectural registers (CR2, GPRs, vector state).`,
            recommendation: `Zeroize and scrub scratch registers (RAX, RDX, CR2, vector state) before executing hypervisor return in #${fnLower.includes('ve') ? 'VE' : 'VC'} handlers.`,
          });
          registerLeakViolations++;
        }
      }

      // Audit 3: Dynamic Page Conversion & State Transition Sequence Invariant
      if (fn.body) {
        walk(fn.body, {
          enter: (node) => {
            if (node.type === 'CallExpression') {
              const callee = extractIdentifier(node.callee);
              const nodeLine = node.line || fnLine;

              if (callee && PAGE_CONVERSION_FUNCS.has(callee)) {
                // Must be guarded by proper flush / barrier and pvalidate / page accept in fn.body
                const hasFlushBarrier = this._fnContainsFlushBarrier(fn.body);
                const hasPvalOrAccept = this._fnContainsPvalOrAccept(fn.body);

                if (!hasFlushBarrier || !hasPvalOrAccept) {
                  findings.push({
                    ruleId: 'C-SEC-050',
                    title: 'Unvalidated Dynamic Page State Transition Invariant Failure',
                    file: filePath,
                    line: nodeLine,
                    column: node.column || 1,
                    cwe: 'CWE-119',
                    owasp: 'A04:2026 - Insecure Design',
                    severity: 'HIGH',
                    findingType: MemoryCloakingFindingType.UNVALIDATED_PAGE_STATE_TRANSITION,
                    message: `Dynamic confidential page state conversion call '${callee}' executed without atomic memory flush/barrier and pvalidate/tdg_mem_page_accept synchronization.`,
                    recommendation: `Ensure clflush/mfence precedes page conversion and execute PVALIDATE(validate=0) or TDG_MEM_PAGE_ACCEPT atomically to prevent stale cloaked ciphertext execution.`,
                  });
                  unvalidatedTransitionViolations++;
                }
              }

              // Audit 4: Hypervisor Memory Cloaking Remap Access
              if (callee && (callee.includes('ioremap_cache') || callee.includes('set_page_shared_remap') || callee.includes('snp_remap_pfn'))) {
                const hasRmpVerify = this._fnContainsRmpCheck(fn.body);
                if (!hasRmpVerify) {
                  findings.push({
                    ruleId: 'C-SEC-050',
                    title: 'Hypervisor Memory Cloaking Remap Without RMP Integrity Verification',
                    file: filePath,
                    line: nodeLine,
                    column: node.column || 1,
                    cwe: 'CWE-1037',
                    owasp: 'A04:2026 - Insecure Design',
                    severity: 'HIGH',
                    findingType: MemoryCloakingFindingType.HYPERVISOR_MEMORY_CLOAKING_REMAP,
                    message: `Physical page remapping in '${callee}' lacks RMP page validation check, permitting untrusted hypervisor to silently substitute encrypted memory with cloaked backing frames.`,
                    recommendation: `Invoke rmp_check() or verify validated RMP entry before mapping or accessing remapped confidential guest physical frames.`,
                  });
                  cloakingRemapViolations++;
                }
              }
            }
          },
        });
      }
    }

    return {
      findings,
      summary: {
        totalMemoryCloakingViolations: findings.length,
        pfInvariantViolations,
        unvalidatedTransitionViolations,
        cloakingRemapViolations,
        registerLeakViolations,
      },
    };
  }

  _fnContainsBoundsCheck(body) {
    let hasCheck = false;
    walk(body, {
      enter(node) {
        if (node.type === 'IfStatement') {
          const ids = extractAllIdentifiers(node.test);
          for (const id of ids) {
            const lower = id.toLowerCase();
            if (lower.includes('gpa') || lower.includes('addr') || lower.includes('fault') || lower.includes('cr2')) {
              hasCheck = true;
            }
          }
        }
      },
    });
    return hasCheck;
  }

  _fnContainsValidationCheck(body) {
    let hasVal = false;
    walk(body, {
      enter(node) {
        if (node.type === 'CallExpression') {
          const callee = extractIdentifier(node.callee);
          if (callee) {
            const lower = callee.toLowerCase();
            if (
              lower.includes('pvalidate') ||
              lower.includes('tdg_mem_page_accept') ||
              lower.includes('rmp_check') ||
              lower.includes('is_private_gpa') ||
              lower.includes('tdx_is_private') ||
              lower.includes('validate_page_state')
            ) {
              hasVal = true;
            }
          }
        }
      },
    });
    return hasVal;
  }

  _fnContainsRegisterScrub(body) {
    let hasScrub = false;
    walk(body, {
      enter(node) {
        if (node.type === 'CallExpression') {
          const callee = extractIdentifier(node.callee);
          if (callee) {
            const lower = callee.toLowerCase();
            if (lower.includes('scrub') || lower.includes('zeroize') || lower.includes('memzero') || lower.includes('clear_regs')) {
              hasScrub = true;
            }
          }
        }
      },
    });
    return hasScrub;
  }

  _fnContainsHypervisorExit(body) {
    let hasExit = false;
    walk(body, {
      enter(node) {
        if (node.type === 'CallExpression') {
          const callee = extractIdentifier(node.callee);
          if (callee) {
            const lower = callee.toLowerCase();
            if (
              lower.includes('vmmcall') ||
              lower.includes('vmcall') ||
              lower.includes('tdcall') ||
              lower.includes('ghcb_do_hypercall') ||
              lower.includes('rsi_host_call')
            ) {
              hasExit = true;
            }
          }
        }
      },
    });
    return hasExit;
  }

  _fnContainsFlushBarrier(body) {
    let hasFlush = false;
    walk(body, {
      enter(node) {
        if (node.type === 'CallExpression') {
          const callee = extractIdentifier(node.callee);
          if (callee) {
            const lower = callee.toLowerCase();
            if (
              lower.includes('clflush') ||
              lower.includes('clflushopt') ||
              lower.includes('mfence') ||
              lower.includes('wbinvd') ||
              lower.includes('clzero') ||
              lower.includes('mb')
            ) {
              hasFlush = true;
            }
          }
        }
      },
    });
    return hasFlush;
  }

  _fnContainsPvalOrAccept(body) {
    let hasPval = false;
    walk(body, {
      enter(node) {
        if (node.type === 'CallExpression') {
          const callee = extractIdentifier(node.callee);
          if (callee) {
            const lower = callee.toLowerCase();
            if (
              lower.includes('pvalidate') ||
              lower.includes('tdg_mem_page_accept') ||
              lower.includes('tdx_accept') ||
              lower.includes('rmp_make_private') ||
              lower.includes('rmp_make_shared') ||
              lower.includes('rsi_set_addr_range_state')
            ) {
              hasPval = true;
            }
          }
        }
      },
    });
    return hasPval;
  }

  _fnContainsRmpCheck(body) {
    let hasCheck = false;
    walk(body, {
      enter(node) {
        if (node.type === 'CallExpression') {
          const callee = extractIdentifier(node.callee);
          if (callee) {
            const lower = callee.toLowerCase();
            if (
              lower.includes('rmp_check') ||
              lower.includes('rmp_validate') ||
              lower.includes('tdx_verify_private') ||
              lower.includes('cca_check_realm_ipa')
            ) {
              hasCheck = true;
            }
          }
        }
      },
    });
    return hasCheck;
  }
}
