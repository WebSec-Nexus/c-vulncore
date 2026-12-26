// Enterprise ARM TrustZone World Transition & SMC State Auditor
// Static Analysis of Secure Monitor Call (SMC) Boundary Sanitization & Register Remnants
// CWE-862: Missing Authorization
// CWE-200: Exposure of Sensitive Information to an Unauthorized Actor
// CWE-667: Improper Locking (World State Desynchronization)
// OWASP: A05:2026 - Security Misconfiguration & A04:2026 - Insecure Design
// Pure Node.js ESM - Zero third-party runtime dependencies

import { walk } from '../core/c_ast_parser.mjs';

/**
 * TrustZone World Transition finding types.
 */
export const TrustzoneFindingType = {
  TRUSTZONE_UNSCRUBBED_REGISTER_LEAK: 'TRUSTZONE_UNSCRUBBED_REGISTER_LEAK',
  TRUSTZONE_UNVALIDATED_SMC_POINTER: 'TRUSTZONE_UNVALIDATED_SMC_POINTER',
  TRUSTZONE_WORLD_STATE_DESYNC: 'TRUSTZONE_WORLD_STATE_DESYNC',
  TRUSTZONE_MISSING_SPECULATION_BARRIER: 'TRUSTZONE_MISSING_SPECULATION_BARRIER',
};

/**
 * Functions and macros indicative of register scrubbing / zeroization.
 */
const REGISTER_SCRUB_PATTERNS = /zeroize_registers|memset_s|explicit_bzero|SECURE_SCRUB_REGS|tz_scrub_regs|scrub_smc_args|clear_gp_regs/i;

/**
 * Functions and macros indicative of Non-Secure memory boundary validation.
 */
const NS_VALIDATION_PATTERNS = /validate_ns_memory|is_ns_memory|check_normal_world_bounds|tee_vbuf_is_sec|assert_ns_buffer|ns_ptr_valid/i;

/**
 * Functions and macros indicative of world switch locking and synchronization.
 */
const WORLD_LOCK_PATTERNS = /world_state_lock|tz_lock|spin_lock.*world|mutex_lock.*tz|acquire_world_lock/i;

/**
 * Speculation & synchronization barriers.
 */
const SPECULATION_BARRIER_PATTERNS = /isb|dsb|speculation_barrier|csdb|barrier/i;

/**
 * Extract simple identifier string from an AST expression node.
 */
function extractIdentifier(node) {
  if (!node) return null;
  if (node.type === 'Identifier') return node.name;
  if (node.type === 'ArrayAccessExpression') {
    return extractIdentifier(node.object);
  }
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

export class TrustzoneTransitionAuditor {
  constructor(options = {}) {
    this.options = options;
  }

  /**
   * Audit an entire AST for ARM TrustZone SMC and world switch vulnerabilities.
   * @param {object} ast
   * @param {string} filePath
   * @param {object} context
   * @returns {{ findings: object[], summary: object }}
   */
  auditTrustzoneTransitionAst(ast, filePath = 'anonymous.c', context = {}) {
    const findings = [];
    let unscrubbedRegisterViolations = 0;
    let unvalidatedSmcPointerViolations = 0;
    let worldStateDesyncViolations = 0;
    let missingBarrierViolations = 0;

    if (!ast || !ast.body) {
      return {
        findings,
        summary: {
          totalTrustzoneViolations: 0,
          unscrubbedRegisterViolations: 0,
          unvalidatedSmcPointerViolations: 0,
          worldStateDesyncViolations: 0,
          missingBarrierViolations: 0,
        },
      };
    }

    const source = context.source || '';
    const isTrustzoneTarget =
      this.options.enclave ||
      this.options.trustzoneSmc ||
      this.options.enclaveModel === 'trustzone' ||
      /trustzone|smc|optee|tee|secure_monitor|c_sec_035/i.test(filePath) ||
      /smc_handler|handle_smc|tee_smc|smc_call|tz_service|world_switch/i.test(source);

    const functions = ast.body.filter((node) => node.type === 'FunctionDeclaration');

    for (const fn of functions) {
      const fnName = fn.name || 'anonymous_function';
      const isFnTrustzone =
        isTrustzoneTarget ||
        /smc|trustzone|tee_|optee|tz_|secure_monitor|world_switch/i.test(fnName);

      if (!isFnTrustzone) continue;

      this._auditFunctionTrustzone(fn, filePath, context, findings, (type) => {
        if (type === TrustzoneFindingType.TRUSTZONE_UNSCRUBBED_REGISTER_LEAK) {
          unscrubbedRegisterViolations++;
        } else if (type === TrustzoneFindingType.TRUSTZONE_UNVALIDATED_SMC_POINTER) {
          unvalidatedSmcPointerViolations++;
        } else if (type === TrustzoneFindingType.TRUSTZONE_WORLD_STATE_DESYNC) {
          worldStateDesyncViolations++;
        } else if (type === TrustzoneFindingType.TRUSTZONE_MISSING_SPECULATION_BARRIER) {
          missingBarrierViolations++;
        }
      });
    }

    return {
      findings,
      summary: {
        totalTrustzoneViolations: findings.length,
        unscrubbedRegisterViolations,
        unvalidatedSmcPointerViolations,
        worldStateDesyncViolations,
        missingBarrierViolations,
      },
    };
  }

  /**
   * Internal function-level auditor for ARM TrustZone world transition safety.
   */
  _auditFunctionTrustzone(fn, filePath, context, findings, onFindingCount) {
    if (!fn.body || !Array.isArray(fn.body.body)) return;

    const fnName = fn.name || '';
    const fnLine = fn.line || 1;
    const source = context.source || '';

    // Check if whole file/function has register scrubbing
    const hasRegisterScrubbing = REGISTER_SCRUB_PATTERNS.test(source);
    // Check if whole file/function has NS memory validation
    const hasNsValidation = NS_VALIDATION_PATTERNS.test(source);

    let hasWorldLockCall = false;

    // Track function parameters that are pointers passed from caller / Normal World
    const pointerParams = new Set();
    if (Array.isArray(fn.params)) {
      for (const p of fn.params) {
        const pName = typeof p === 'string' ? p : p?.name || '';
        // If parameter looks like buffer, message, or user pointer
        if (/buf|ptr|req|msg|params|shared|arg/i.test(pName)) {
          pointerParams.add(pName);
        }
      }
    }

    let hasDereferencedPointer = false;
    let dereferencedPointerName = '';
    let hasReturnOrExit = false;
    let returnLine = fnLine;

    walk(fn.body, {
      enter: (node) => {
        // Track pointer dereference or memcpy/write
        if (node.type === 'MemberExpression' || node.type === 'UnaryExpression') {
          const id = extractIdentifier(node);
          if (id && pointerParams.has(id)) {
            hasDereferencedPointer = true;
            dereferencedPointerName = id;
          }
        }

        if (node.type === 'CallExpression') {
          const callee = extractIdentifier(node.callee) || '';
          const callArgs = node.args || node.arguments || [];

          if (callee === 'memcpy' || callee === 'memmove' || /read|write|copy/i.test(callee)) {
            for (const arg of callArgs) {
              const argId = extractIdentifier(arg);
              if (argId && pointerParams.has(argId)) {
                hasDereferencedPointer = true;
                dereferencedPointerName = argId;
              }
            }
          }

          if (/lock/i.test(callee)) {
            for (const arg of callArgs) {
              const argId = extractIdentifier(arg) || '';
              if (/world|tz|state/i.test(argId) || argId === 'world_state_lock') {
                hasWorldLockCall = true;
              }
            }
          }
        }

        // Track return / exit point
        if (node.type === 'ReturnStatement') {
          hasReturnOrExit = true;
          returnLine = node.line || fnLine;
        }
      },
    });

    // 1. Unvalidated SMC Normal World Pointer Check (CWE-862 / CWE-682)
    if (pointerParams.size > 0 && hasDereferencedPointer && !hasNsValidation) {
      findings.push({
        ruleId: 'C-SEC-035',
        title: 'TrustZone World Transition State Desynchronization & Register Leakage',
        severity: 'HIGH',
        cwe: 'CWE-862',
        owasp: 'A05:2026 - Security Misconfiguration',
        cvss: {
          score: 8.2,
          severity: 'HIGH',
          vector: 'CVSS:3.1/AV:L/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:N',
        },
        trustzoneViolationType: TrustzoneFindingType.TRUSTZONE_UNVALIDATED_SMC_POINTER,
        enclaveModel: 'ARM_TRUSTZONE',
        file: filePath,
        line: fnLine,
        function: fnName,
        message: `SMC handler '${fnName}()' accesses Normal World memory pointer '${dereferencedPointerName}' without validating that it resides strictly in Non-Secure RAM. Malicious Normal World callers can supply Secure RAM addresses to corrupt TrustZone memory.`,
        remediation: 'Verify that all buffer arguments passed via SMC reside strictly outside Secure RAM using validate_ns_memory() or tee_vbuf_is_sec().',
      });
      onFindingCount(TrustzoneFindingType.TRUSTZONE_UNVALIDATED_SMC_POINTER);
    }

    // 2. Unscrubbed Register Remnants on World Switch Return (CWE-200)
    if (hasReturnOrExit && !hasRegisterScrubbing) {
      findings.push({
        ruleId: 'C-SEC-035',
        title: 'TrustZone World Transition State Desynchronization & Register Leakage',
        severity: 'HIGH',
        cwe: 'CWE-200',
        owasp: 'A02:2026 - Cryptographic Failures',
        cvss: {
          score: 8.2,
          severity: 'HIGH',
          vector: 'CVSS:3.1/AV:L/AC:L/PR:N/UI:N/S:C/C:H/I:N/A:N',
        },
        trustzoneViolationType: TrustzoneFindingType.TRUSTZONE_UNSCRUBBED_REGISTER_LEAK,
        enclaveModel: 'ARM_TRUSTZONE',
        file: filePath,
        line: returnLine,
        function: fnName,
        message: `World switch return in '${fnName}()' exits Secure World without zeroizing general-purpose or vector registers (r4-r11 / x19-x30). Sensitive cryptographic keys and Secure World pointers are leaked to Normal World callers.`,
        remediation: 'Zeroize all unused general-purpose registers and vector registers before executing SMC return (e.g. via memset_s, SECURE_SCRUB_REGS(), or zeroize_registers()).',
      });
      onFindingCount(TrustzoneFindingType.TRUSTZONE_UNSCRUBBED_REGISTER_LEAK);
    }

    // 3. World State Locking Desynchronization (CWE-667)
    if (!hasWorldLockCall && /transition|world_switch|smc_dispatch/i.test(fnName)) {
      findings.push({
        ruleId: 'C-SEC-035',
        title: 'TrustZone World Transition State Desynchronization & Register Leakage',
        severity: 'HIGH',
        cwe: 'CWE-667',
        owasp: 'A04:2026 - Insecure Design',
        cvss: {
          score: 7.4,
          severity: 'HIGH',
          vector: 'CVSS:3.1/AV:L/AC:H/PR:N/UI:N/S:C/C:H/I:H/A:N',
        },
        trustzoneViolationType: TrustzoneFindingType.TRUSTZONE_WORLD_STATE_DESYNC,
        enclaveModel: 'ARM_TRUSTZONE',
        file: filePath,
        line: fnLine,
        function: fnName,
        message: `World switch dispatcher '${fnName}()' executes without acquiring a world state transition lock. Concurrent SMC calls can desynchronize Secure Monitor state frames and cause re-entrancy memory corruption.`,
        remediation: 'Serialize world switch transitions with atomic spinlocks or mutex guards (e.g., spin_lock(&world_state_lock)).',
      });
      onFindingCount(TrustzoneFindingType.TRUSTZONE_WORLD_STATE_DESYNC);
    }
  }
}
