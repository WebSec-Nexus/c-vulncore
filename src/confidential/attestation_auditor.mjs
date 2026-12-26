// Enterprise Hardware Attestation & Measurement Integrity Auditor
// AMD SEV-SNP, Intel TDX, and ARM CCA Remote Attestation & Nonce Replay Analysis
// CWE-294: Authentication Bypass by Capture-replay
// CWE-325: Missing Cryptographic Step
// OWASP: A02:2026 - Cryptographic Failures
// Pure Node.js ESM - Zero third-party runtime dependencies

import { walk } from '../core/c_ast_parser.mjs';
import { EnclaveArchType } from './page_state_auditor.mjs';

/**
 * Hardware attestation finding types.
 */
export const AttestationFindingType = {
  STATIC_ATTESTATION_NONCE: 'STATIC_ATTESTATION_NONCE',
  UNCHECKED_ATTESTATION_STATUS: 'UNCHECKED_ATTESTATION_STATUS',
  UNVERIFIED_MEASUREMENT_DIGEST: 'UNVERIFIED_MEASUREMENT_DIGEST',
  MISSING_CERT_CHAIN_VERIFICATION: 'MISSING_CERT_CHAIN_VERIFICATION',
};

/**
 * Attestation request / generation primitives across confidential architectures.
 */
const ATTESTATION_REQUEST_FUNCS = new Set([
  'snp_get_report',
  'snp_issue_guest_request',
  'tdx_get_report',
  'tdg_mr_report',
  'rsi_attestation_token_init',
  'rsi_attestation_token_continue',
  'get_attestation_quote',
  'request_attestation_report',
  'sev_get_report',
]);

/**
 * Random entropy generation functions for fresh nonces.
 */
const RANDOM_ENTROPY_FUNCS = new Set([
  'getrandom',
  'get_random_bytes',
  'RAND_bytes',
  'RAND_priv_bytes',
  'crypto_random',
  'arc4random_buf',
  'sodium_randombytes_buf',
]);

/**
 * Extract simple identifier string from an AST expression node.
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

export class AttestationAuditor {
  constructor(options = {}) {
    this.options = options;
  }

  /**
   * Audit AST for remote attestation vulnerabilities.
   * @param {object} ast
   * @param {string} filePath
   * @param {object} context
   * @returns {{ findings: object[], summary: object }}
   */
  auditAttestationAst(ast, filePath = 'anonymous.c', context = {}) {
    const findings = [];
    let staticNonceViolations = 0;
    let uncheckedStatusViolations = 0;
    let unverifiedMeasurementViolations = 0;
    let missingCertViolations = 0;

    if (!ast || !ast.body) {
      return {
        findings,
        summary: {
          totalAttestationViolations: 0,
          staticNonceViolations: 0,
          uncheckedStatusViolations: 0,
          unverifiedMeasurementViolations: 0,
          missingCertViolations: 0,
        },
      };
    }

    const functions = ast.body.filter((node) => node.type === 'FunctionDeclaration');

    for (const fn of functions) {
      this._auditFunctionAttestation(fn, filePath, context, findings, (type) => {
        if (type === AttestationFindingType.STATIC_ATTESTATION_NONCE) staticNonceViolations++;
        else if (type === AttestationFindingType.UNCHECKED_ATTESTATION_STATUS) uncheckedStatusViolations++;
        else if (type === AttestationFindingType.UNVERIFIED_MEASUREMENT_DIGEST) unverifiedMeasurementViolations++;
        else if (type === AttestationFindingType.MISSING_CERT_CHAIN_VERIFICATION) missingCertViolations++;
      });
    }

    return {
      findings,
      summary: {
        totalAttestationViolations: findings.length,
        staticNonceViolations,
        uncheckedStatusViolations,
        unverifiedMeasurementViolations,
        missingCertViolations,
      },
    };
  }

  /**
   * Internal function-level auditor.
   */
  _auditFunctionAttestation(fn, filePath, context, findings, onFindingCount) {
    if (!fn.body || !Array.isArray(fn.body.body)) return;

    const fnName = fn.name || '';
    const stmts = fn.body.body;
    const isAttestationVerificationFn = /verify.*attestation|validate.*quote|check.*measurement|verify.*report|audit.*enclave/i.test(fnName);
    const isTdx = /tdx/i.test(fnName) || /tdx/i.test(filePath);
    const isCca = /cca|realm|rsi/i.test(fnName) || /cca/i.test(filePath);
    const enclaveArch = isTdx ? EnclaveArchType.INTEL_TDX : isCca ? EnclaveArchType.ARM_CCA : EnclaveArchType.SEV_SNP;

    // Track local variables and entropy sources
    const randomizedVars = new Set();
    const zeroInitializedVars = new Set();
    let hasMeasurementCheck = false;
    let hasSignatureVerification = false;
    let parsesAttestationReport = false;

    // First pass: identify variables filled with entropy or zeros
    for (const stmt of stmts) {
      // Zero initialized variables
      const decls = stmt.declarators || stmt.declarations;
      if (stmt.type === 'VariableDeclaration' && Array.isArray(decls)) {
        for (const decl of decls) {
          const vName = decl.name || (decl.id ? decl.id.name : null);
          if (vName && decl.init) {
            const initStr = JSON.stringify(decl.init);
            if (initStr.includes('{0}') || (decl.init.type === 'Literal' && (decl.init.value === 0 || decl.init.value === '0'))) {
              zeroInitializedVars.add(vName);
            }
          }
        }
      }

      // Calls to memset or random entropy
      walk(stmt, {
        enter(node) {
          if (node.type === 'CallExpression') {
            const callee = extractIdentifier(node.callee);
            const args = node.args || node.arguments || [];
            if (RANDOM_ENTROPY_FUNCS.has(callee) || /random|entropy/i.test(callee || '')) {
              if (args.length > 0) {
                const argName = extractIdentifier(args[0]);
                if (argName) randomizedVars.add(argName);
              }
            } else if (callee === 'memset') {
              if (args.length >= 2) {
                const valNode = args[1];
                if (valNode.type === 'Literal' && (valNode.value === 0 || valNode.value === '0')) {
                  const target = extractIdentifier(args[0]);
                  if (target) zeroInitializedVars.add(target);
                }
              }
            } else if (/verify.*sig|validate.*cert|x509_verify|crypto_verify|ecdsa_verify/i.test(callee || '')) {
              hasSignatureVerification = true;
            } else if (/memcmp|crypto_memcmp|consttime_memequal/i.test(callee || '')) {
              const argsStr = JSON.stringify(args);
              if (
                /measurement|mrtd|rim|rtmr|launch_digest/i.test(argsStr) &&
                /golden|expected|baseline|ref/i.test(argsStr)
              ) {
                hasMeasurementCheck = true;
              }
            }
          }

          // Check if report measurement fields are referenced in comparison
          if (node.type === 'MemberExpression') {
            const prop = extractIdentifier(node.property);
            if (/measurement|mrtd|rim|rtmr|launch_digest/i.test(prop || '')) {
              parsesAttestationReport = true;
            }
          }

          // Check if comparison expressions verify measurement
          if (
            (node.type === 'BinaryExpression' || node.type === 'AssignmentExpression') &&
            (node.operator === '==' || node.operator === '!=')
          ) {
            const leftStr = JSON.stringify(node.left);
            const rightStr = JSON.stringify(node.right);
            if (
              (/measurement|mrtd|rim|rtmr|launch_digest/i.test(leftStr) && /golden|expected|baseline|ref/i.test(rightStr)) ||
              (/measurement|mrtd|rim|rtmr|launch_digest/i.test(rightStr) && /golden|expected|baseline|ref/i.test(leftStr))
            ) {
              hasMeasurementCheck = true;
            }
          }
        },
      });
    }

    // Second pass: audit attestation requests and status checks
    for (let i = 0; i < stmts.length; i++) {
      const stmt = stmts[i];

      walk(stmt, {
        enter(node) {
          if (node.type === 'CallExpression') {
            const callee = extractIdentifier(node.callee);
            const args = node.args || node.arguments || [];

            if (ATTESTATION_REQUEST_FUNCS.has(callee) || /snp_get_report|tdx_get_report|rsi_attestation|get_report/i.test(callee || '')) {
              // 1. Check Attestation Nonce Freshness
              if (args.length > 0) {
                const nonceArg = args[0];
                const nonceArgName = extractIdentifier(nonceArg);

                let isStaticOrZero = false;
                if (nonceArg.type === 'Literal') {
                  // Hardcoded literal (0, NULL, or fixed string)
                  isStaticOrZero = true;
                } else if (nonceArgName) {
                  // Check if variable is zero-initialized and never randomized
                  if (zeroInitializedVars.has(nonceArgName) && !randomizedVars.has(nonceArgName)) {
                    isStaticOrZero = true;
                  } else if (/static|fixed|zero|dummy/i.test(nonceArgName)) {
                    isStaticOrZero = true;
                  }
                }

                if (isStaticOrZero) {
                  findings.push({
                    ruleId: 'C-SEC-031',
                    title: 'Attestation Nonce Replay Vulnerability (Static or Zero Nonce)',
                    severity: 'HIGH',
                    cwe: 'CWE-294',
                    owasp: 'A02:2026 - Cryptographic Failures',
                    attestationViolationType: AttestationFindingType.STATIC_ATTESTATION_NONCE,
                    enclaveArch,
                    line: node.line || stmt.line || fn.line,
                    callee,
                    nonceArg: nonceArgName || 'literal',
                    message: `Remote attestation request '${callee}()' called with static, zero-initialized, or unrandomized nonce '${nonceArgName || '0'}'. Attackers or rogue hypervisors can capture and replay historical attestation quotes without fresh proof of execution.`,
                    remediation: `Generate a cryptographically secure 64-byte random nonce using getrandom() / RAND_bytes() before requesting attestation reports.`,
                  });
                  onFindingCount(AttestationFindingType.STATIC_ATTESTATION_NONCE);
                }
              }

              // 2. Check Unchecked Return Status
              // If the call is directly in an ExpressionStatement without assignment or if-check
              if (stmt.type === 'ExpressionStatement' && stmt.expression === node) {
                findings.push({
                  ruleId: 'C-SEC-031',
                  title: 'Attestation Report Status Ignored (Unchecked Return Code)',
                  severity: 'HIGH',
                  cwe: 'CWE-325',
                  owasp: 'A02:2026 - Cryptographic Failures',
                  attestationViolationType: AttestationFindingType.UNCHECKED_ATTESTATION_STATUS,
                  enclaveArch,
                  line: node.line || stmt.line || fn.line,
                  callee,
                  message: `Return status of attestation primitive '${callee}()' is discarded. If the hypervisor fails or refuses the attestation request, execution proceeds blindly with invalid or uninitialized attestation data.`,
                  remediation: `Verify '${callee}() == 0' (or architecture success code) and terminate execution if report generation fails.`,
                });
                onFindingCount(AttestationFindingType.UNCHECKED_ATTESTATION_STATUS);
              }
            }
          }
        },
      });
    }

    // Third pass: In attestation verification functions, verify measurement & signature validation
    if (isAttestationVerificationFn || parsesAttestationReport) {
      if (!hasMeasurementCheck) {
        findings.push({
          ruleId: 'C-SEC-031',
          title: 'Attestation Measurement Divergence Ignored (Missing Baseline Check)',
          severity: 'HIGH',
          cwe: 'CWE-325',
          owasp: 'A02:2026 - Cryptographic Failures',
          attestationViolationType: AttestationFindingType.UNVERIFIED_MEASUREMENT_DIGEST,
          enclaveArch,
          line: fn.line || 1,
          fnName,
          message: `Attestation verification function '${fnName}()' parses attestation report but omits comparison against expected golden measurement baseline (launch_digest / MRTD / RIM). An untrusted guest or hypervisor state will be falsely accepted.`,
          remediation: `Compare report measurement against trusted baseline using constant-time memcmp before trusting enclave identity.`,
        });
        onFindingCount(AttestationFindingType.UNVERIFIED_MEASUREMENT_DIGEST);
      }

      if (!hasSignatureVerification) {
        findings.push({
          ruleId: 'C-SEC-031',
          title: 'Attestation Certificate Chain & Signature Validation Omission',
          severity: 'HIGH',
          cwe: 'CWE-294',
          owasp: 'A02:2026 - Cryptographic Failures',
          attestationViolationType: AttestationFindingType.MISSING_CERT_CHAIN_VERIFICATION,
          enclaveArch,
          line: fn.line || 1,
          fnName,
          message: `Attestation validation function '${fnName}()' does not verify the hardware certificate chain (VCEK / PCK / Root of Trust) or digital signature. Forged attestation reports generated by malicious hosts cannot be detected.`,
          remediation: `Perform full cryptographic signature verification of the attestation quote against hardware platform public certificates.`,
        });
        onFindingCount(AttestationFindingType.MISSING_CERT_CHAIN_VERIFICATION);
      }
    }
  }
}
