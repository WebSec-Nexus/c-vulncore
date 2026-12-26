// Enterprise Enclave Transient Execution & Controlled-Channel Side-Channel Auditor
// Static Analysis of Intel SGX & Open Enclave AEP Controlled-Channel Address Leakage
// CWE-200: Exposure of Sensitive Information to an Unauthorized Actor
// CWE-385: Covert Channel (Side-Channel / Controlled-Channel)
// CWE-1037: Processor Optimization Removal or Modification of Security-critical Code
// OWASP: A02:2026 - Cryptographic Failures & A04:2026 - Insecure Design
// Pure Node.js ESM - Zero third-party runtime dependencies

import { walk } from '../core/c_ast_parser.mjs';

/**
 * Enclave AEP Controlled-Channel Finding Types.
 */
export const EnclaveAepFindingType = {
  ENCLAVE_SECRET_DEPENDENT_BRANCH: 'ENCLAVE_SECRET_DEPENDENT_BRANCH',
  ENCLAVE_SECRET_INDEXED_TABLE: 'ENCLAVE_SECRET_INDEXED_TABLE',
  ENCLAVE_UNMASKED_AEP_HANDLER: 'ENCLAVE_UNMASKED_AEP_HANDLER',
  ENCLAVE_UNALIGNED_SECRET_PAGE_CROSSING: 'ENCLAVE_UNALIGNED_SECRET_PAGE_CROSSING',
};

/**
 * Enclave Architecture Models.
 */
export const EnclaveModelType = {
  INTEL_SGX: 'INTEL_SGX',
  ARM_TRUSTZONE: 'ARM_TRUSTZONE',
  OPEN_ENCLAVE: 'OPEN_ENCLAVE',
  HYBRID: 'HYBRID',
  GENERIC: 'GENERIC',
};

/**
 * Secret/sensitive keywords in identifiers.
 */
const SECRET_NAME_PATTERNS = /key|secret|priv|seed|token|pin|password|master_secret|aes_ctx|rsa_d|scalar/i;

/**
 * Oblivious & constant-time mitigation primitives that eliminate controlled-channel leaks.
 */
const OBLIVIOUS_MITIGATION_PATTERNS = /oblivious|oram|branchless|ct_select|ct_cmov|mask_select|ct_lookup|bit_mask|constant_time/i;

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

export class AepControlledChannelAuditor {
  constructor(options = {}) {
    this.options = options;
  }

  /**
   * Audit an entire AST for Enclave AEP and controlled-channel side-channel vulnerabilities.
   * @param {object} ast
   * @param {string} filePath
   * @param {object} context
   * @returns {{ findings: object[], summary: object }}
   */
  auditAepControlledChannelAst(ast, filePath = 'anonymous.c', context = {}) {
    const findings = [];
    let secretBranchViolations = 0;
    let secretTableViolations = 0;
    let unmaskedAepViolations = 0;
    let unalignedPageCrossingViolations = 0;

    if (!ast || !ast.body) {
      return {
        findings,
        summary: {
          totalAepViolations: 0,
          secretBranchViolations: 0,
          secretTableViolations: 0,
          unmaskedAepViolations: 0,
          unalignedPageCrossingViolations: 0,
          enclaveModel: this.detectEnclaveModel(context.source || '', filePath),
        },
      };
    }

    const source = context.source || '';
    const isEnclaveTarget =
      this.options.enclave ||
      this.options.aepLeakage ||
      this.options.enclaveModel === 'sgx' ||
      /sgx|enclave|openenclave|aep|controlled_channel|c_sec_034/i.test(filePath) ||
      /sgx_trts|sgx_tseal|sgx_status_t|enclave_entry|aep_handler|openenclave/i.test(source);

    const functions = ast.body.filter((node) => node.type === 'FunctionDeclaration');

    for (const fn of functions) {
      const fnName = fn.name || 'anonymous_function';
      const isFnEnclave =
        isEnclaveTarget ||
        /enclave|sgx|oe_|trusted|secure_compute|aep/i.test(fnName);

      if (!isFnEnclave) continue;

      this._auditFunctionAep(fn, filePath, context, findings, (type) => {
        if (type === EnclaveAepFindingType.ENCLAVE_SECRET_DEPENDENT_BRANCH) {
          secretBranchViolations++;
        } else if (type === EnclaveAepFindingType.ENCLAVE_SECRET_INDEXED_TABLE) {
          secretTableViolations++;
        } else if (type === EnclaveAepFindingType.ENCLAVE_UNMASKED_AEP_HANDLER) {
          unmaskedAepViolations++;
        } else if (type === EnclaveAepFindingType.ENCLAVE_UNALIGNED_SECRET_PAGE_CROSSING) {
          unalignedPageCrossingViolations++;
        }
      });
    }

    return {
      findings,
      summary: {
        totalAepViolations: findings.length,
        secretBranchViolations,
        secretTableViolations,
        unmaskedAepViolations,
        unalignedPageCrossingViolations,
        enclaveModel: this.detectEnclaveModel(source, filePath),
      },
    };
  }

  /**
   * Internal function-level auditor for AEP controlled-channel hazards.
   */
  _auditFunctionAep(fn, filePath, context, findings, onFindingCount) {
    if (!fn.body || !Array.isArray(fn.body.body)) return;

    const fnName = fn.name || '';
    const fnLine = fn.line || 1;
    const source = context.source || '';

    // Check if entire function uses verified oblivious or ORAM execution
    const hasObliviousContext =
      OBLIVIOUS_MITIGATION_PATTERNS.test(fnName) ||
      /oblivious_lookup|oram_read|branchless_select|ct_select|mask_select/i.test(source);

    // Track secret variables in scope
    const secretVars = new Set();
    if (Array.isArray(fn.params)) {
      for (const p of fn.params) {
        const pName = typeof p === 'string' ? p : p?.name || '';
        if (SECRET_NAME_PATTERNS.test(pName)) {
          secretVars.add(pName);
        }
      }
    }

    // Inspect statements for declarations, secret branching, and table indexing
    walk(fn.body, {
      enter: (node) => {
        // 1. Identify Secret Variable Declarations
        if (node.type === 'VariableDeclaration') {
          const decls = node.declarators || node.declarations || [];
          for (const d of decls) {
            const dName = d.name || (d.id ? d.id.name : null);
            if (dName && SECRET_NAME_PATTERNS.test(dName)) {
              secretVars.add(dName);
            }
          }
        }

        // 2. Secret-Dependent Branching (CWE-200 / CWE-1037)
        if (node.type === 'IfStatement' || node.type === 'ConditionalExpression' || node.type === 'WhileStatement') {
          if (!hasObliviousContext) {
            const condIds = extractAllIdentifiers(node.test || node.condition);
            let hasSecretInCond = false;
            let secretIdUsed = '';

            for (const id of condIds) {
              if (secretVars.has(id) || SECRET_NAME_PATTERNS.test(id)) {
                hasSecretInCond = true;
                secretIdUsed = id;
                break;
              }
            }

            if (hasSecretInCond) {
              // Ensure branch is not already branchless / masked
              const condStr = JSON.stringify(node.test || node.condition || {});
              if (!OBLIVIOUS_MITIGATION_PATTERNS.test(condStr)) {
                const line = node.line || fnLine;
                findings.push({
                  ruleId: 'C-SEC-034',
                  title: 'Enclave Asynchronous Page Fault Controlled-Channel Leakage',
                  severity: 'HIGH',
                  cwe: 'CWE-200',
                  owasp: 'A02:2026 - Cryptographic Failures',
                  cvss: {
                    score: 7.9,
                    severity: 'HIGH',
                    vector: 'CVSS:3.1/AV:L/AC:L/PR:H/UI:N/S:C/C:H/I:N/A:N',
                  },
                  aepLeakageType: EnclaveAepFindingType.ENCLAVE_SECRET_DEPENDENT_BRANCH,
                  enclaveModel: this.detectEnclaveModel(source, filePath),
                  file: filePath,
                  line,
                  function: fnName,
                  message: `Secret-dependent conditional branch on '${secretIdUsed}' in enclave function '${fnName}()'. Branch divergence causes observable 4KB page access transitions exploitable via untrusted OS page faults (AEP).`,
                  remediation: 'Eliminate secret-dependent branching within enclave code using constant-time branchless selection or bitwise masking (e.g., ct_select / branchless_mux).',
                });
                onFindingCount(EnclaveAepFindingType.ENCLAVE_SECRET_DEPENDENT_BRANCH);
              }
            }
          }
        }

        // 3. Secret-Indexed Table / Array Access (CWE-385)
        if (
          node.type === 'ArrayAccessExpression' ||
          (node.type === 'MemberExpression' && node.computed)
        ) {
          if (!hasObliviousContext) {
            const indexNode = node.index || node.property;
            const indexIds = extractAllIdentifiers(indexNode);
            let hasSecretIndex = false;
            let secretIndexName = '';

            for (const id of indexIds) {
              if (secretVars.has(id) || SECRET_NAME_PATTERNS.test(id)) {
                hasSecretIndex = true;
                secretIndexName = id;
                break;
              }
            }

            if (hasSecretIndex) {
              const line = node.line || fnLine;
              findings.push({
                ruleId: 'C-SEC-034',
                title: 'Enclave Asynchronous Page Fault Controlled-Channel Leakage',
                severity: 'HIGH',
                cwe: 'CWE-385',
                owasp: 'A02:2026 - Cryptographic Failures',
                cvss: {
                  score: 7.9,
                  severity: 'HIGH',
                  vector: 'CVSS:3.1/AV:L/AC:L/PR:H/UI:N/S:C/C:H/I:N/A:N',
                },
                aepLeakageType: EnclaveAepFindingType.ENCLAVE_SECRET_INDEXED_TABLE,
                enclaveModel: this.detectEnclaveModel(source, filePath),
                file: filePath,
                line,
                function: fnName,
                message: `Secret-indexed array/table lookup via '${secretIndexName}' in enclave function '${fnName}()'. Lookups across multi-page tables leak secret index bits to untrusted hypervisors via page fault telemetry.`,
                remediation: 'Replace direct memory lookups with address-oblivious memory access (ORAM) or branchless linear scanning with bitwise masks.',
              });
              onFindingCount(EnclaveAepFindingType.ENCLAVE_SECRET_INDEXED_TABLE);
            }
          }
        }

        // 4. Unmasked AEP / Exception Handler (CWE-200)
        if (node.type === 'CallExpression') {
          const callee = extractIdentifier(node.callee);
          if (
            callee === 'sgx_register_exception_handler' ||
            callee === 'oe_add_vectored_exception_handler' ||
            /register.*aep|set_aep_handler/i.test(callee || '')
          ) {
            const hasScrubbingInSource = /scrub_fault_addr|mask_cr2|clear_ssa_gprs|sgx_exception_vector/i.test(source);
            if (!hasScrubbingInSource) {
              const line = node.line || fnLine;
              findings.push({
                ruleId: 'C-SEC-034',
                title: 'Enclave Asynchronous Page Fault Controlled-Channel Leakage',
                severity: 'HIGH',
                cwe: 'CWE-200',
                owasp: 'A04:2026 - Insecure Design',
                cvss: {
                  score: 7.5,
                  severity: 'HIGH',
                  vector: 'CVSS:3.1/AV:L/AC:L/PR:H/UI:N/S:C/C:H/I:N/A:N',
                },
                aepLeakageType: EnclaveAepFindingType.ENCLAVE_UNMASKED_AEP_HANDLER,
                enclaveModel: this.detectEnclaveModel(source, filePath),
                file: filePath,
                line,
                function: fnName,
                message: `Enclave exception / AEP handler registered via '${callee}()' without fault address scrubbing. Exiting AEP handlers with unmasked fault addresses exposes SSA state to untrusted hosts.`,
                remediation: 'Sanitize fault registers and verify exception vectors before exiting enclave AEP handlers.',
              });
              onFindingCount(EnclaveAepFindingType.ENCLAVE_UNMASKED_AEP_HANDLER);
            }
          }
        }
      },
    });
  }

  /**
   * Classify enclave model from source cues and file context.
   * @param {string} source
   * @param {string} filePath
   * @returns {string}
   */
  detectEnclaveModel(source = '', filePath = '') {
    const text = (source + ' ' + filePath).toLowerCase();
    if (text.includes('openenclave') || text.includes('oe_')) return EnclaveModelType.OPEN_ENCLAVE;
    if (text.includes('trustzone') || text.includes('optee') || text.includes('smc')) return EnclaveModelType.ARM_TRUSTZONE;
    if (text.includes('sgx') || text.includes('intel')) return EnclaveModelType.INTEL_SGX;
    return EnclaveModelType.GENERIC;
  }
}
