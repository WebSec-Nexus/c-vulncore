// Enterprise Lattice Cryptography Polynomial NTT Side-Channel & Modular Reduction Auditor
// Static Detection of Variable-Time Reduction, Branching Centered Reduction, and Unblinded Secrets
// CWE-208: Observable Timing Discrepancy
// CWE-385: Covert Timing Channel
// OWASP: A02:2026 - Cryptographic Failures
// Pure Node.js ESM - Zero third-party runtime dependencies

import { walk } from '../core/c_ast_parser.mjs';

/**
 * Lattice NTT and Polynomial Arithmetic Finding Types.
 */
export const LatticeNttFindingType = {
  NTT_VARIABLE_TIME_REDUCTION: 'NTT_VARIABLE_TIME_REDUCTION',
  NTT_BRANCHING_CENTERED_REDUCTION: 'NTT_BRANCHING_CENTERED_REDUCTION',
  NTT_VARIABLE_TIME_BARRETT: 'NTT_VARIABLE_TIME_BARRETT',
  LATTICE_UNBLINDED_SECRET_POLYNOMIAL: 'LATTICE_UNBLINDED_SECRET_POLYNOMIAL',
  NTT_TWIDDLE_TIMING_LEAK: 'NTT_TWIDDLE_TIMING_LEAK',
};

/**
 * Known lattice moduli across standard PQC schemes (FIPS 203, FIPS 204, Falcon, NTRU).
 */
const LATTICE_MODULI = new Set([
  3329,     // ML-KEM / Kyber q
  8380417,  // ML-DSA / Dilithium q
  12289,    // Falcon / NewHope q
  7681,     // NTRU / Frodo q
]);

/**
 * Half-moduli for centered reduction comparisons (q - 1) / 2.
 */
const HALF_MODULI = new Set([
  1664,     // (3329 - 1) / 2
  4190208,  // (8380417 - 1) / 2
  6144,     // (12289 - 1) / 2
  3840,     // (7681 - 1) / 2
]);

/**
 * Moduli identifier names in common PQC libraries (PQClean, liboqs, reference code).
 */
const MODULUS_IDENTIFIER_PATTERN = /^(KYBER_Q|MLKEM_Q|DILITHIUM_Q|MLDSA_Q|FALCON_Q|NTRU_Q|LATTICE_Q|Q)$/i;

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
 * Get numeric value from an AST node.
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

export class LatticeNttAuditor {
  constructor(options = {}) {
    this.options = options;
  }

  /**
   * Audit AST for variable-time polynomial reductions and NTT timing leaks.
   * @param {object} ast
   * @param {string} filePath
   * @param {object} context
   * @returns {{ findings: object[], summary: object }}
   */
  auditLatticeNttAst(ast, filePath = 'anonymous.c', context = {}) {
    const findings = [];
    let modularReductionViolations = 0;
    let centeredReductionViolations = 0;
    let barrettViolations = 0;
    let unblindedPolyViolations = 0;
    let twiddleTimingViolations = 0;

    if (!ast || !ast.body) {
      return {
        findings,
        summary: {
          totalLatticeNttViolations: 0,
          modularReductionViolations: 0,
          centeredReductionViolations: 0,
          barrettViolations: 0,
          unblindedPolyViolations: 0,
          twiddleTimingViolations: 0,
        },
      };
    }

    walk(ast, {
      enter(node) {
        // 1. Audit IfStatements for conditional modular reduction and centered reduction
        if (node.type === 'IfStatement') {
          const testNode = node.test;
          if (testNode && (testNode.type === 'BinaryExpression' || testNode.type === 'LogicalExpression')) {
            const operator = testNode.operator;
            const leftNum = getNumericValue(testNode.left);
            const rightNum = getNumericValue(testNode.right);
            const leftId = extractIdentifier(testNode.left);
            const rightId = extractIdentifier(testNode.right);

            const isModulusCompare =
              LATTICE_MODULI.has(rightNum) ||
              LATTICE_MODULI.has(leftNum) ||
              MODULUS_IDENTIFIER_PATTERN.test(rightId || '') ||
              MODULUS_IDENTIFIER_PATTERN.test(leftId || '');

            const isHalfModulusCompare =
              HALF_MODULI.has(rightNum) ||
              HALF_MODULI.has(leftNum) ||
              /HALF_Q|Q_DIV_2/i.test(rightId || '') ||
              /HALF_Q|Q_DIV_2/i.test(leftId || '');

            // Check for Branching Modular Reduction: if (val >= 3329) val -= 3329;
            if (isModulusCompare && (operator === '>=' || operator === '>' || operator === '<=' || operator === '<')) {
              let hasSubOrAddModulus = false;
              walk(node.consequent, {
                enter(stmt) {
                  const targetAssign = stmt.type === 'AssignmentExpression' ? stmt : stmt.expression?.type === 'AssignmentExpression' ? stmt.expression : null;
                  if (targetAssign) {
                    const assignOp = targetAssign.operator;
                    const rNum = getNumericValue(targetAssign.right);
                    const rId = extractIdentifier(targetAssign.right);
                    if (
                      (assignOp === '-=' || assignOp === '+=') &&
                      (LATTICE_MODULI.has(rNum) || MODULUS_IDENTIFIER_PATTERN.test(rId || ''))
                    ) {
                      hasSubOrAddModulus = true;
                    }
                    if (targetAssign.right && targetAssign.right.type === 'BinaryExpression') {
                      const binRightNum = getNumericValue(targetAssign.right.right);
                      const binRightId = extractIdentifier(targetAssign.right.right);
                      if (LATTICE_MODULI.has(binRightNum) || MODULUS_IDENTIFIER_PATTERN.test(binRightId || '')) {
                        hasSubOrAddModulus = true;
                      }
                    }
                  }
                },
              });

              if (hasSubOrAddModulus) {
                modularReductionViolations++;
                const line = node.line || 1;
                const modVal = rightNum || leftNum || rightId || leftId || 'q';
                findings.push({
                  ruleId: 'C-SEC-033',
                  title: 'Variable-Time Lattice Modular Reduction Side-Channel',
                  line,
                  file: filePath,
                  severity: 'HIGH',
                  cwe: 'CWE-208',
                  owasp: 'A02:2026 - Cryptographic Failures',
                  latticeViolationType: LatticeNttFindingType.NTT_VARIABLE_TIME_REDUCTION,
                  cvss: {
                    score: 7.4,
                    vector: 'CVSS:3.1/AV:L/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N',
                  },
                  message: `Variable-time modular reduction branch detected ('if (... >= ${modVal})'). Secret polynomial coefficients leak through branch prediction and CPU execution time discrepancy. Implement branchless, constant-time Montgomery or Barrett reduction with bitwise arithmetic.`,
                  lineText: context.getLineText ? context.getLineText(line) : '',
                });
              }
            }

            // Check for Branching Centered Reduction: if (r > 1664) r -= 3329;
            if (isHalfModulusCompare && (operator === '>' || operator === '>=')) {
              let hasSubtractFullModulus = false;
              walk(node.consequent, {
                enter(stmt) {
                  const targetAssign = stmt.type === 'AssignmentExpression' ? stmt : stmt.expression?.type === 'AssignmentExpression' ? stmt.expression : null;
                  if (targetAssign) {
                    const rNum = getNumericValue(targetAssign.right);
                    const rId = extractIdentifier(targetAssign.right);
                    if (LATTICE_MODULI.has(rNum) || MODULUS_IDENTIFIER_PATTERN.test(rId || '')) {
                      hasSubtractFullModulus = true;
                    }
                    if (targetAssign.right && targetAssign.right.type === 'BinaryExpression') {
                      const bNum = getNumericValue(targetAssign.right.right);
                      const bId = extractIdentifier(targetAssign.right.right);
                      if (LATTICE_MODULI.has(bNum) || MODULUS_IDENTIFIER_PATTERN.test(bId || '')) {
                        hasSubtractFullModulus = true;
                      }
                    }
                  }
                },
              });

              if (hasSubtractFullModulus) {
                centeredReductionViolations++;
                const line = node.line || 1;
                findings.push({
                  ruleId: 'C-SEC-033',
                  title: 'Branching Centered Modular Reduction Sign-Leakage',
                  line,
                  file: filePath,
                  severity: 'HIGH',
                  cwe: 'CWE-385',
                  owasp: 'A02:2026 - Cryptographic Failures',
                  latticeViolationType: LatticeNttFindingType.NTT_BRANCHING_CENTERED_REDUCTION,
                  cvss: {
                    score: 7.4,
                    vector: 'CVSS:3.1/AV:L/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N',
                  },
                  message: `Branching centered modular reduction detected. Testing against half-modulus reveals the positive/negative sign of secret polynomial coefficients via conditional jump timing. Replace with constant-time bitwise mask arithmetic.`,
                  lineText: context.getLineText ? context.getLineText(line) : '',
                });
              }
            }
          }
        }

        // 2. Audit Function Declarations for Barrett / Montgomery reduction functions and Unblinded Secret Polynomials
        if (node.type === 'FunctionDeclaration') {
          const fnName = node.name || (typeof node.id === 'string' ? node.id : extractIdentifier(node.id));

          // Audit Barrett / Montgomery reduction for conditional branching
          if (fnName && /barrett|montgomery|fqmul/i.test(fnName)) {
            let hasConditionalBranch = false;
            walk(node.body, {
              enter(child) {
                if (child.type === 'IfStatement' || child.type === 'ConditionalExpression') {
                  hasConditionalBranch = true;
                }
              },
            });

            if (hasConditionalBranch) {
              barrettViolations++;
              const line = node.line || 1;
              findings.push({
                ruleId: 'C-SEC-033',
                title: 'Non-Constant-Time Barrett / Montgomery Polynomial Reduction',
                line,
                file: filePath,
                severity: 'HIGH',
                cwe: 'CWE-208',
                owasp: 'A02:2026 - Cryptographic Failures',
                latticeViolationType: LatticeNttFindingType.NTT_VARIABLE_TIME_BARRETT,
                cvss: {
                  score: 7.1,
                  vector: 'CVSS:3.1/AV:L/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N',
                },
                message: `Modular reduction function '${fnName}' contains conditional branches. Standard cryptographic NTT modular reduction must execute in strictly constant time with zero branches.`,
                lineText: context.getLineText ? context.getLineText(line) : '',
              });
            }
          }

          // Audit Unblinded Secret Polynomial Multiplication in Secret Context
          if (fnName && /poly.*mul|polyvec.*pointwise|poly.*basemul/i.test(fnName)) {
            // Check if function parameters or body reference secret key or private polynomials
            const allIds = extractAllIdentifiers(node);
            const paramNames = (node.params || []).map((p) => p.name || extractIdentifier(p) || '');
            const isSecretContext =
              Array.from(allIds).some((id) => /secret|sk|privkey|s_vec/i.test(id)) ||
              paramNames.some((p) => /secret|sk|privkey/i.test(p)) ||
              /secret|sk/i.test(fnName);

            let hasBlindingOrMasking = false;
            walk(node.body, {
              enter(child) {
                if (child.type === 'CallExpression') {
                  const cName = extractIdentifier(child.callee);
                  if (cName && /blind|mask|random|perturb|ct_cmov/i.test(cName)) {
                    hasBlindingOrMasking = true;
                  }
                }
              },
            });

            if (isSecretContext && !hasBlindingOrMasking && (context.options?.auditBlinding || this.options?.auditBlinding)) {
              unblindedPolyViolations++;
              const line = node.line || 1;
              findings.push({
                ruleId: 'C-SEC-033',
                title: 'Unblinded Secret Key Polynomial Multiplication',
                line,
                file: filePath,
                severity: 'MEDIUM',
                cwe: 'CWE-385',
                owasp: 'A02:2026 - Cryptographic Failures',
                latticeViolationType: LatticeNttFindingType.LATTICE_UNBLINDED_SECRET_POLYNOMIAL,
                cvss: {
                  score: 5.5,
                  vector: 'CVSS:3.1/AV:P/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N',
                },
                message: `Lattice polynomial multiplication '${fnName}' processes secret-key polynomials without masking or blinding, exposing intermediate NTT coefficients to physical electromagnetic (EM) and differential power analysis (DPA).`,
                lineText: context.getLineText ? context.getLineText(line) : '',
              });
            }
          }
        }
      },
    });

    const totalViolations =
      modularReductionViolations +
      centeredReductionViolations +
      barrettViolations +
      unblindedPolyViolations +
      twiddleTimingViolations;

    return {
      findings,
      summary: {
        totalLatticeNttViolations: totalViolations,
        modularReductionViolations,
        centeredReductionViolations,
        barrettViolations,
        unblindedPolyViolations,
        twiddleTimingViolations,
      },
    };
  }
}
