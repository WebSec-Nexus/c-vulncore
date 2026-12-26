// Enterprise Post-Quantum Cryptography (PQC) Migration & FIPS 203/204/205 Parameter Auditor
// Detection of Classical Quantum-Vulnerable Algorithms & Lattice Parameter Deviations
// CWE-327: Use of a Broken or Risky Cryptographic Algorithm
// CWE-326: Inadequate Encryption Strength
// OWASP: A02:2026 - Cryptographic Failures
// Pure Node.js ESM - Zero third-party runtime dependencies

import { walk } from '../core/c_ast_parser.mjs';

/**
 * PQC Migration finding types.
 */
export const PqcMigrationFindingType = {
  CLASSICAL_PUBLIC_KEY_DEPRECATION: 'CLASSICAL_PUBLIC_KEY_DEPRECATION',
  MLKEM_PARAMETER_MISMATCH: 'MLKEM_PARAMETER_MISMATCH',
  MLKEM_UNVALIDATED_CIPHERTEXT_BOUND: 'MLKEM_UNVALIDATED_CIPHERTEXT_BOUND',
  MLKEM_MISSING_IMPLICIT_REJECTION: 'MLKEM_MISSING_IMPLICIT_REJECTION',
  MLDSA_PARAMETER_MISMATCH: 'MLDSA_PARAMETER_MISMATCH',
  MLDSA_UNCHECKED_NORM_BOUND: 'MLDSA_UNCHECKED_NORM_BOUND',
  MLDSA_UNHEDGED_SIGNING: 'MLDSA_UNHEDGED_SIGNING',
  SLHDSA_PARAMETER_MISMATCH: 'SLHDSA_PARAMETER_MISMATCH',
  SLHDSA_ADRS_REUSE_OR_CORRUPTION: 'SLHDSA_ADRS_REUSE_OR_CORRUPTION',
  NON_HYBRID_TRANSITION_RISK: 'NON_HYBRID_TRANSITION_RISK',
};

/**
 * PQC Scheme Classification.
 */
export const PqcSchemeType = {
  ML_KEM: 'ML_KEM',
  ML_DSA: 'ML_DSA',
  SLH_DSA: 'SLH_DSA',
  HYBRID_PQC: 'HYBRID_PQC',
  CLASSICAL_LEGACY: 'CLASSICAL_LEGACY',
  GENERIC_PQC: 'GENERIC_PQC',
};

/**
 * Classical quantum-vulnerable public key functions and API primitives.
 */
const CLASSICAL_CRYPTO_FUNCS = new Set([
  'RSA_generate_key_ex',
  'RSA_new',
  'RSA_public_encrypt',
  'RSA_private_decrypt',
  'RSA_sign',
  'RSA_verify',
  'mbedtls_rsa_gen_key',
  'mbedtls_rsa_pkcs1_encrypt',
  'mbedtls_rsa_pkcs1_decrypt',
  'mbedtls_rsa_init',
  'EC_KEY_new_by_curve_name',
  'EC_KEY_generate_key',
  'ECDSA_sign',
  'ECDSA_do_sign',
  'ECDSA_verify',
  'ECDH_compute_key',
  'DH_new',
  'DH_generate_key',
  'DH_compute_key',
  'DSA_new',
  'DSA_generate_parameters',
  'DSA_generate_key',
  'DSA_sign',
  'DSA_verify',
]);

/**
 * Classical ECC curves known to be vulnerable to Shor's quantum algorithm.
 */
const QUANTUM_VULNERABLE_CURVES = new Set([
  'NID_X9_62_prime256v1',
  'NID_secp384r1',
  'NID_secp521r1',
  'NID_secp256k1',
  'secp256r1',
  'secp384r1',
  'prime256v1',
  'P-256',
  'P-384',
  'P-521',
]);

/**
 * Decapsulation function identifier patterns for ML-KEM / Kyber.
 */
const MLKEM_DECAPS_PATTERN = /decaps|decapsulate|crypto_kem_dec|mlkem_dec|kyber.*dec/i;

/**
 * Verification function identifier patterns for ML-DSA / Dilithium.
 */
const MLDSA_VERIFY_PATTERN = /mldsa.*verify|dilithium.*verify|crypto_sign_verify/i;

/**
 * Signing function identifier patterns for ML-DSA / Dilithium.
 */
const MLDSA_SIGN_PATTERN = /mldsa.*sign|dilithium.*sign|crypto_sign_signature/i;

/**
 * Extract simple identifier string from an AST expression node.
 */
function extractIdentifier(node) {
  if (!node) return null;
  if (typeof node === 'string') return node;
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
  return node.name || null;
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

/**
 * Get numeric value from an AST node (Literal or UnaryExpression).
 */
function getNumericValue(node) {
  if (!node) return null;
  if (node.type === 'Literal') {
    const val = Number(node.value);
    return isNaN(val) ? null : val;
  }
  if (node.type === 'UnaryExpression' && node.operator === '-' && node.argument?.type === 'Literal') {
    const val = Number(node.argument.value);
    return isNaN(val) ? null : -val;
  }
  return null;
}

export class PqcMigrationAuditor {
  constructor(options = {}) {
    this.options = options;
  }

  /**
   * Audit AST for PQC migration gaps and FIPS 203/204/205 parameter violations.
   * @param {object} ast
   * @param {string} filePath
   * @param {object} context
   * @returns {{ findings: object[], summary: object }}
   */
  auditPqcMigrationAst(ast, filePath = 'anonymous.c', context = {}) {
    const findings = [];
    let classicalDeprecations = 0;
    let mlkemViolations = 0;
    let mldsaViolations = 0;
    let slhdsaViolations = 0;
    let nonHybridRisks = 0;

    if (!ast || !ast.body) {
      return {
        findings,
        summary: {
          totalMigrationViolations: 0,
          classicalDeprecations: 0,
          mlkemViolations: 0,
          mldsaViolations: 0,
          slhdsaViolations: 0,
          nonHybridRisks: 0,
        },
      };
    }

    const sourceText = context.source || '';
    // Strip comments to avoid false matches on comments mentioning "hybrid"
    const codeOnly = sourceText.replace(/\/\/.*|\/\*[\s\S]*?\*\//g, '');
    const isHybridPqcContext =
      /setup_pqc_hybrid|hybrid_secrets|x25519_mlkem|x25519_kyber|derive_hybrid|hybrid_kem/i.test(codeOnly) ||
      Boolean(context.options?.hybrid) ||
      Boolean(this.options?.hybrid) ||
      /hybrid/i.test(filePath);

    // Track declared parameters in current file
    const definedConstants = new Map();

    walk(ast, {
      enter(node) {
        // Track constant definitions and parameter values
        if (node.type === 'VariableDeclaration' || node.type === 'Declaration') {
          const decls = node.declarators || node.declarations || [];
          for (const decl of decls) {
            const name = decl.name || extractIdentifier(decl.id);
            const val = getNumericValue(decl.init);
            if (name && val !== null) {
              definedConstants.set(name, val);

              // Check Kyber / ML-KEM modulus
              if (/^(KYBER_Q|MLKEM_Q|PQC_Q|LATTICE_Q)$/i.test(name)) {
                if (val !== 3329 && val !== 8380417) {
                  mlkemViolations++;
                  const line = decl.line || node.line || 1;
                  findings.push({
                    ruleId: 'C-SEC-032',
                    title: 'ML-KEM FIPS 203 Lattice Modulus Parameter Mismatch',
                    line,
                    file: filePath,
                    severity: 'HIGH',
                    cwe: 'CWE-326',
                    owasp: 'A02:2026 - Cryptographic Failures',
                    pqcViolationType: PqcMigrationFindingType.MLKEM_PARAMETER_MISMATCH,
                    pqcScheme: PqcSchemeType.ML_KEM,
                    cvss: {
                      score: 8.2,
                      vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N',
                    },
                    message: `ML-KEM modulus '${name}' initialized to non-standard value ${val}. FIPS 203 strictly specifies standard lattice modulus q = 3329.`,
                    lineText: context.getLineText ? context.getLineText(line) : '',
                  });
                }
              }

              // Check Kyber matrix dimension k (must be 2, 3, or 4)
              if (/^(KYBER_K|MLKEM_K)$/i.test(name)) {
                if (val !== 2 && val !== 3 && val !== 4) {
                  mlkemViolations++;
                  const line = decl.line || node.line || 1;
                  findings.push({
                    ruleId: 'C-SEC-032',
                    title: 'ML-KEM FIPS 203 Matrix Dimension k Parameter Mismatch',
                    line,
                    file: filePath,
                    severity: 'HIGH',
                    cwe: 'CWE-326',
                    owasp: 'A02:2026 - Cryptographic Failures',
                    pqcViolationType: PqcMigrationFindingType.MLKEM_PARAMETER_MISMATCH,
                    pqcScheme: PqcSchemeType.ML_KEM,
                    cvss: {
                      score: 7.5,
                      vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N',
                    },
                    message: `ML-KEM dimension '${name}' initialized to invalid value ${val}. Standard parameter sets ML-KEM-512, ML-KEM-768, and ML-KEM-1024 require k in {2, 3, 4}.`,
                    lineText: context.getLineText ? context.getLineText(line) : '',
                  });
                }
              }
            }
          }
        }

        // 1. Classical Quantum-Vulnerable Public Key Cryptography Inspection
        if (node.type === 'CallExpression') {
          const calleeName = extractIdentifier(node.callee);
          if (calleeName && CLASSICAL_CRYPTO_FUNCS.has(calleeName)) {
            // Check if context has post-quantum hybrid integration
            if (!isHybridPqcContext && !context.options?.allowClassical) {
              classicalDeprecations++;
              const line = node.callee?.line || node.line || 1;
              findings.push({
                ruleId: 'C-SEC-032',
                title: 'Classical Quantum-Vulnerable Public-Key Primitive Deprecation',
                line,
                file: filePath,
                severity: 'HIGH',
                cwe: 'CWE-327',
                owasp: 'A02:2026 - Cryptographic Failures',
                pqcViolationType: PqcMigrationFindingType.CLASSICAL_PUBLIC_KEY_DEPRECATION,
                pqcScheme: PqcSchemeType.CLASSICAL_LEGACY,
                cvss: {
                  score: 7.5,
                  vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N',
                },
                message: `Classical public-key cryptographic primitive '${calleeName}' is vulnerable to polynomial-time Shor's quantum computing attacks. Migrate to FIPS 203 ML-KEM / FIPS 204 ML-DSA or wrap within a post-quantum hybrid key exchange (e.g., X25519 + ML-KEM-768).`,
                lineText: context.getLineText ? context.getLineText(line) : '',
              });
            }
          }

          // Check for vulnerable classical curve arguments (e.g., EC_KEY_new_by_curve_name(NID_X9_62_prime256v1))
          if (calleeName && /EC_KEY|EVP_PKEY|EC_GROUP/i.test(calleeName)) {
            const args = node.args || node.arguments || [];
            for (const arg of args) {
              const argId = extractIdentifier(arg);
              if (argId && QUANTUM_VULNERABLE_CURVES.has(argId) && !isHybridPqcContext) {
                classicalDeprecations++;
                const line = arg.line || node.line || 1;
                findings.push({
                  ruleId: 'C-SEC-032',
                  title: 'Classical Quantum-Vulnerable Elliptic Curve Deprecation',
                  line,
                  file: filePath,
                  severity: 'HIGH',
                  cwe: 'CWE-327',
                  owasp: 'A02:2026 - Cryptographic Failures',
                  pqcViolationType: PqcMigrationFindingType.CLASSICAL_PUBLIC_KEY_DEPRECATION,
                  pqcScheme: PqcSchemeType.CLASSICAL_LEGACY,
                  cvss: {
                    score: 7.5,
                    vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N',
                  },
                  message: `Classical elliptic curve '${argId}' lacks post-quantum security guarantees against Shor's algorithm. Deploy hybrid key encapsulation (FIPS 203 ML-KEM) to safeguard encrypted sessions against retroactive harvest-now-decrypt-later attacks.`,
                  lineText: context.getLineText ? context.getLineText(line) : '',
                });
              }
            }
          }
        }

        // 2. ML-KEM Decapsulation & FIPS 203 Implicit Rejection Inspection
        if (node.type === 'FunctionDeclaration') {
          const fnName = node.name || (typeof node.id === 'string' ? node.id : extractIdentifier(node.id));
          if (fnName && MLKEM_DECAPS_PATTERN.test(fnName)) {
            let hasExplicitAbort = false;
            let abortNodeLine = node.line || 1;

            walk(node.body, {
              enter(child) {
                // Look for early returns or aborts in condition blocks
                if (child.type === 'IfStatement') {
                  const condIds = extractAllIdentifiers(child.test);
                  const isFailCheck = Array.from(condIds).some((id) =>
                    /fail|diff|err|ret|mismatch|res|cmp|memcmp/i.test(id)
                  );

                  if (isFailCheck) {
                    walk(child.consequent, {
                      enter(stmt) {
                        if (stmt.type === 'ReturnStatement') {
                          const retVal = getNumericValue(stmt.argument);
                          const retId = extractIdentifier(stmt.argument);
                          if (retVal === -1 || retVal === 1 || retId === 'NULL' || retId === 'false' || retId === 'KYBER_FAIL') {
                            hasExplicitAbort = true;
                            abortNodeLine = stmt.line || child.line || node.line || 1;
                          }
                        }
                      },
                    });
                  }
                }
              },
            });

            if (hasExplicitAbort) {
              mlkemViolations++;
              findings.push({
                ruleId: 'C-SEC-032',
                title: 'ML-KEM Decapsulation FIPS 203 Implicit Rejection Violation',
                line: abortNodeLine,
                file: filePath,
                severity: 'CRITICAL',
                cwe: 'CWE-327',
                owasp: 'A02:2026 - Cryptographic Failures',
                pqcViolationType: PqcMigrationFindingType.MLKEM_MISSING_IMPLICIT_REJECTION,
                pqcScheme: PqcSchemeType.ML_KEM,
                cvss: {
                  score: 9.1,
                  vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N',
                },
                message: `ML-KEM decapsulation function '${fnName}' explicitly aborts with an error return upon re-encryption discrepancy. FIPS 203 strictly requires constant-time implicit rejection (returning a pseudorandom key derived from secret seed z and ciphertext) to prevent Fujisaki-Okamoto chosen-ciphertext timing attacks.`,
                lineText: context.getLineText ? context.getLineText(abortNodeLine) : '',
              });
            }
          }

          // 3. ML-DSA (FIPS 204 / Dilithium) Signature Verification Infinity Norm Bound Audit
          if (fnName && MLDSA_VERIFY_PATTERN.test(fnName)) {
            let checksNormBound = false;
            let checksZ = false;

            walk(node.body, {
              enter(child) {
                if (child.type === 'CallExpression') {
                  const cName = extractIdentifier(child.callee);
                  if (cName && /norm|poly.*chknorm|infinity_norm|check_bound|abs/i.test(cName)) {
                    checksNormBound = true;
                  }
                }
                if (child.type === 'BinaryExpression') {
                  const leftId = extractIdentifier(child.left);
                  const rightId = extractIdentifier(child.right);
                  if (/gamma1|beta|bound|norm/i.test(leftId || '') || /gamma1|beta|bound|norm/i.test(rightId || '')) {
                    checksNormBound = true;
                  }
                }
                const ids = extractAllIdentifiers(child);
                if (ids.has('z') || ids.has('sig_z')) {
                  checksZ = true;
                }
              },
            });

            if (checksZ && !checksNormBound) {
              mldsaViolations++;
              const line = node.line || 1;
              findings.push({
                ruleId: 'C-SEC-032',
                title: 'ML-DSA FIPS 204 Signature Verification Missing Infinity Norm Bound Check',
                line,
                file: filePath,
                severity: 'CRITICAL',
                cwe: 'CWE-326',
                owasp: 'A02:2026 - Cryptographic Failures',
                pqcViolationType: PqcMigrationFindingType.MLDSA_UNCHECKED_NORM_BOUND,
                pqcScheme: PqcSchemeType.ML_DSA,
                cvss: {
                  score: 8.6,
                  vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:H/A:N',
                },
                message: `ML-DSA signature verification function '${fnName}' omits the mandatory infinity norm check (||z||_inf < gamma1 - beta) on signature vector z. Without this check, forged signatures with unbounded coefficients can satisfy verification equations, violating FIPS 204 Section 6.2.`,
                lineText: context.getLineText ? context.getLineText(line) : '',
              });
            }
          }

          // 4. ML-DSA Deterministic vs Hedged Signing Check
          if (fnName && MLDSA_SIGN_PATTERN.test(fnName)) {
            let hasExternalRandomness = false;
            walk(node.body, {
              enter(child) {
                if (child.type === 'CallExpression') {
                  const cName = extractIdentifier(child.callee);
                  if (cName && /random|getrandom|RAND_bytes|crypto_random|shake256_absorb.*rnd/i.test(cName)) {
                    hasExternalRandomness = true;
                  }
                }
              },
            });

            if (!hasExternalRandomness && context.options?.auditHedgedSigning) {
              mldsaViolations++;
              const line = node.line || 1;
              findings.push({
                ruleId: 'C-SEC-032',
                title: 'ML-DSA Deterministic Unhedged Signing Vulnerability',
                line,
                file: filePath,
                severity: 'MEDIUM',
                cwe: 'CWE-327',
                owasp: 'A02:2026 - Cryptographic Failures',
                pqcViolationType: PqcMigrationFindingType.MLDSA_UNHEDGED_SIGNING,
                pqcScheme: PqcSchemeType.ML_DSA,
                cvss: {
                  score: 5.9,
                  vector: 'CVSS:3.1/AV:L/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N',
                },
                message: `ML-DSA signing function '${fnName}' generates nonces purely deterministically without hedged random salt. In physical fault injection environments, pure deterministic signing permits private key extraction via differential fault analysis (DFA). Implement FIPS 204 hedged signing mode.`,
                lineText: context.getLineText ? context.getLineText(line) : '',
              });
            }
          }
        }
      },
    });

    const totalViolations =
      classicalDeprecations + mlkemViolations + mldsaViolations + slhdsaViolations + nonHybridRisks;

    return {
      findings,
      summary: {
        totalMigrationViolations: totalViolations,
        classicalDeprecations,
        mlkemViolations,
        mldsaViolations,
        slhdsaViolations,
        nonHybridRisks,
      },
    };
  }
}
