// Enterprise Cryptographic Constant-Time Auditor: Secret Flow & Timing Leak Analysis
// CWE-208: Observable Timing Discrepancy / CWE-385: Covert Timing Channel
// OWASP: A02:2026 - Cryptographic Failures
// Pure Node.js ESM - Zero third-party runtime dependencies

import { walk } from '../core/c_ast_parser.mjs';

/**
 * Secret identifiers, keywords, and parameter naming patterns.
 */
export const SECRET_KEYWORDS = /secret|key|privkey|private_key|passwd|password|token|digest|mac|hmac|tag|auth_tag|signature|sig|nonce|seed|session_key|aes_key|pin|master_secret/i;

/**
 * Cryptographic function naming patterns.
 */
export const CRYPTO_FUNCTION_PATTERN = /crypto|encrypt|decrypt|sign|verify|auth|hmac|sha|md5|aes|des|rsa|ecc|ecdsa|chacha|poly1305|argon|scrypt|bcrypt|pbkdf|mod_exp|montgomery|scalar_mult|pow_mod/i;

/**
 * Functions that verify cryptographic authentication, signatures, or MACs.
 */
export const VERIFICATION_FUNCTION_PATTERN = /verify|authenticate|check_mac|check_tag|check_signature|validate_token|validate_pin|cmp_key/i;

/**
 * Standard variable-time comparison functions known to early-exit on first byte mismatch.
 */
export const VARIABLE_TIME_COMPARE_FUNCS = new Set([
  'memcmp',
  'strcmp',
  'strncmp',
  'bcmp',
  'wcscmp',
  'wcsncmp',
]);

/**
 * Established constant-time memory comparison functions across OpenSSL, libsodium, and kernel.
 */
export const SAFE_CONSTANT_TIME_COMPARE_FUNCS = new Set([
  'CRYPTO_memcmp',
  'sodium_memcmp',
  'crypto_verify_16',
  'crypto_verify_32',
  'crypto_verify_64',
  'timingsafe_bcmp',
  'timingsafe_memcmp',
  'consttime_memequal',
  'constant_time_memcmp',
  'constant_time_eq',
  'nss_crypto_memcmp',
  'mbedtls_ct_memcmp',
]);

/**
 * Constant-time finding types.
 */
export const ConstantTimeFindingType = {
  INSECURE_MEMCMP_SECRET: 'INSECURE_MEMCMP_SECRET',
  EARLY_EXIT_TIMING_LOOP: 'EARLY_EXIT_TIMING_LOOP',
  SECRET_DEPENDENT_BRANCH: 'SECRET_DEPENDENT_BRANCH',
  SECRET_DEPENDENT_ARITHMETIC: 'SECRET_DEPENDENT_ARITHMETIC',
};

/**
 * Extract identifier from an AST expression node.
 */
function extractIdentifier(node) {
  if (!node) return null;
  if (node.type === 'Identifier') return node.name;
  if (node.type === 'MemberExpression') {
    const obj = extractIdentifier(node.object);
    const prop = extractIdentifier(node.property);
    return obj && prop ? `${obj}.${prop}` : prop || obj;
  }
  if (node.type === 'UnaryExpression' && (node.operator === '*' || node.operator === '&')) {
    return extractIdentifier(node.argument);
  }
  if (node.type === 'CastExpression') {
    return extractIdentifier(node.expression);
  }
  return null;
}

/**
 * Extract all identifier names from an AST subtree.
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
 * Check if an expression or variable name relates to a cryptographic secret.
 */
function isSecretIdentifier(node, localSecretSet = new Set()) {
  if (!node) return false;
  const ids = extractAllIdentifiers(node);
  for (const id of ids) {
    if (localSecretSet.has(id) || SECRET_KEYWORDS.test(id)) {
      return true;
    }
  }
  return false;
}

/**
 * Check if a function is an intentional constant-time primitive.
 */
function isConstantTimeHelper(fnName, fnNode) {
  if (/constant_time|ct_|timingsafe|safe_memcmp|crypto_verify/i.test(fnName)) return true;
  if (!fnNode || !fnNode.body) return false;

  // Check if function accumulates differences into bitwise OR accumulator (diff |= a ^ b)
  let hasBitwiseAccumulator = false;
  walk(fnNode.body, {
    enter(child) {
      if (child.type === 'AssignmentExpression' && (child.operator === '|=' || child.operator === '^=')) {
        hasBitwiseAccumulator = true;
      }
    },
  });
  return hasBitwiseAccumulator;
}

export class ConstantTimeAuditor {
  constructor(options = {}) {
    this.options = options;
  }

  /**
   * Audit an AST for cryptographic non-constant-time secret flow and timing side-channel leaks.
   * @param {object} ast
   * @param {string} filePath
   * @param {object} context
   * @returns {{ findings: object[], summary: object }}
   */
  auditConstantTimeAst(ast, filePath = 'anonymous.c', context = {}) {
    const findings = [];
    let insecureMemcmpCount = 0;
    let timingLoopsCount = 0;
    let secretBranchCount = 0;
    let secretArithmeticCount = 0;

    walk(ast, {
      enter: (node) => {
        if (node.type === 'FunctionDeclaration' && node.body) {
          const fnName = node.name || '';
          if (isConstantTimeHelper(fnName, node)) {
            return; // Skip false positives on legitimate constant-time helper routines
          }

          // Track local variables identified as sensitive
          const localSecrets = new Set();
          if (Array.isArray(node.params)) {
            for (const param of node.params) {
              const paramName = param.name || (param.declarator && param.declarator.name);
              if (paramName && SECRET_KEYWORDS.test(paramName)) {
                localSecrets.add(paramName);
              }
            }
          }

          // Scan declarations in function body
          walk(node.body, {
            enter(child) {
              if (child.type === 'VariableDeclaration' && Array.isArray(child.declarations)) {
                for (const decl of child.declarations) {
                  if (decl.id && SECRET_KEYWORDS.test(decl.id.name)) {
                    localSecrets.add(decl.id.name);
                  }
                }
              }
            },
          });

          const isCryptoContext = CRYPTO_FUNCTION_PATTERN.test(fnName) || VERIFICATION_FUNCTION_PATTERN.test(fnName);

          // 1. Audit Call Expressions for standard variable-time memcmp on secrets
          this.auditFunctionCalls(node, fnName, localSecrets, isCryptoContext, filePath, findings, (type) => {
            if (type === ConstantTimeFindingType.INSECURE_MEMCMP_SECRET) insecureMemcmpCount++;
          });

          // 2. Audit Loops for Early-Exit comparisons on sensitive buffers
          this.auditFunctionLoops(node, fnName, localSecrets, isCryptoContext, filePath, findings, (type) => {
            if (type === ConstantTimeFindingType.EARLY_EXIT_TIMING_LOOP) timingLoopsCount++;
          });

          // 3. Audit Secret-Dependent Branching in cryptographic routines
          if (isCryptoContext || localSecrets.size > 0) {
            this.auditSecretBranches(node, fnName, localSecrets, filePath, findings, (type) => {
              if (type === ConstantTimeFindingType.SECRET_DEPENDENT_BRANCH) secretBranchCount++;
            });
          }

          // 4. Audit Variable-Time Arithmetic (division/modulo on secrets)
          this.auditSecretArithmetic(node, fnName, localSecrets, isCryptoContext, filePath, findings, (type) => {
            if (type === ConstantTimeFindingType.SECRET_DEPENDENT_ARITHMETIC) secretArithmeticCount++;
          });
        }
      },
    });

    return {
      findings,
      summary: {
        totalTimingViolations: findings.length,
        insecureMemcmpCount,
        timingLoopsCount,
        secretBranchCount,
        secretArithmeticCount,
      },
    };
  }

  /**
   * Audit call expressions for variable-time comparisons on secret data.
   */
  auditFunctionCalls(fnNode, fnName, localSecrets, isCryptoContext, filePath, findings, incrementCounter) {
    walk(fnNode.body, {
      enter: (child) => {
        if (child.type === 'CallExpression') {
          const calleeName = extractIdentifier(child.callee);
          if (calleeName && VARIABLE_TIME_COMPARE_FUNCS.has(calleeName)) {
            const arg0 = child.args && child.args[0];
            const arg1 = child.args && child.args[1];

            const arg0IsSecret = isSecretIdentifier(arg0, localSecrets);
            const arg1IsSecret = isSecretIdentifier(arg1, localSecrets);

            if (arg0IsSecret || arg1IsSecret || isCryptoContext) {
              const line = child.line || fnNode.line || 1;
              const arg0Name = extractIdentifier(arg0) || 'buf1';
              const arg1Name = extractIdentifier(arg1) || 'buf2';

              findings.push({
                ruleId: 'C-SEC-028',
                title: 'Cryptographic Non-Constant-Time Secret Flow & Timing Leak',
                cwe: 'CWE-208',
                owasp: 'A02:2026 - Cryptographic Failures',
                severity: 'HIGH',
                cvss: {
                  score: 7.4,
                  severity: 'HIGH',
                  vector: 'CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N',
                },
                file: filePath,
                line,
                function: fnName,
                timingViolationType: ConstantTimeFindingType.INSECURE_MEMCMP_SECRET,
                callee: calleeName,
                message: `Insecure variable-time buffer comparison '${calleeName}(${arg0Name}, ${arg1Name})' in cryptographic context '${fnName}'. Standard ${calleeName} terminates on the first mismatched byte, creating an observable timing side-channel oracle that exposes private keys or authentication tags.`,
                remediation: `Replace '${calleeName}()' with OpenSSL 'CRYPTO_memcmp()' or libsodium 'sodium_memcmp()' / 'crypto_verify_32()' to guarantee constant-time execution regardless of input data.`,
                suggestedFix: `CRYPTO_memcmp(${arg0Name}, ${arg1Name}, len) == 0`,
              });
              incrementCounter(ConstantTimeFindingType.INSECURE_MEMCMP_SECRET);
            }
          }
        }
      },
    });
  }

  /**
   * Audit loops for early-exit comparisons on sensitive buffers.
   */
  auditFunctionLoops(fnNode, fnName, localSecrets, isCryptoContext, filePath, findings, incrementCounter) {
    walk(fnNode.body, {
      enter: (child) => {
        if (child.type === 'ForStatement' || child.type === 'WhileStatement' || child.type === 'DoWhileStatement') {
          let hasEarlyExit = false;
          let earlyExitLine = child.line || 1;
          let comparedSecret = false;
          let cmpExpression = null;

          walk(child.body, {
            enter(loopChild) {
              if (loopChild.type === 'IfStatement') {
                const cond = loopChild.test || loopChild.condition;
                if (cond && cond.operator && (cond.operator === '!=' || cond.operator === '==' || cond.operator === '<' || cond.operator === '>')) {
                  cmpExpression = cond;
                  if (isSecretIdentifier(cond, localSecrets) || isCryptoContext) {
                    comparedSecret = true;
                  }
                }

                // Check if if-consequent contains return or break
                let exitsEarly = false;
                walk(loopChild.consequent, {
                  enter(sub) {
                    if (sub.type === 'ReturnStatement' || sub.type === 'BreakStatement') {
                      exitsEarly = true;
                      earlyExitLine = sub.line || loopChild.line || child.line || 1;
                    }
                  },
                });

                if (exitsEarly && comparedSecret) {
                  hasEarlyExit = true;
                }
              }
            },
          });

          if (hasEarlyExit && (comparedSecret || isCryptoContext)) {
            findings.push({
              ruleId: 'C-SEC-028',
              title: 'Cryptographic Non-Constant-Time Secret Flow & Timing Leak',
              cwe: 'CWE-208',
              owasp: 'A02:2026 - Cryptographic Failures',
              severity: 'HIGH',
              cvss: {
                score: 7.4,
                severity: 'HIGH',
                vector: 'CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N',
              },
              file: filePath,
              line: earlyExitLine,
              function: fnName,
              timingViolationType: ConstantTimeFindingType.EARLY_EXIT_TIMING_LOOP,
              message: `Early-exit loop comparing cryptographic buffer in function '${fnName}'. Returning or breaking immediately upon mismatch exposes elapsed execution cycles, enabling byte-by-byte timing attacks against the secret.`,
              remediation: `Eliminate early exits and accumulate byte differences into a single bitwise OR accumulator ('diff |= (buf1[i] ^ buf2[i])'), checking 'diff == 0' only after all bytes have been evaluated.`,
              suggestedFix: `volatile uint8_t diff = 0;\nfor (size_t i = 0; i < len; i++) { diff |= (buf1[i] ^ buf2[i]); }\nreturn diff == 0;`,
            });
            incrementCounter(ConstantTimeFindingType.EARLY_EXIT_TIMING_LOOP);
          }
        }
      },
    });
  }

  /**
   * Audit secret-dependent branches in cryptographic routines (e.g. modular exponentiation, scalar mult).
   */
  auditSecretBranches(fnNode, fnName, localSecrets, filePath, findings, incrementCounter) {
    // Only flag secret branches in cryptographic functions where branch prediction reveals private keys
    if (!CRYPTO_FUNCTION_PATTERN.test(fnName)) return;

    walk(fnNode.body, {
      enter: (child) => {
        if (child.type === 'IfStatement') {
          const test = child.test || child.condition;

          // Check if test calls a safe constant-time comparison or verification primitive
          let hasSafeCompareCall = false;
          walk(test, {
            enter(c) {
              if (c.type === 'CallExpression') {
                const callee = extractIdentifier(c.callee);
                if (
                  callee &&
                  (SAFE_CONSTANT_TIME_COMPARE_FUNCS.has(callee) ||
                    VERIFICATION_FUNCTION_PATTERN.test(callee) ||
                    /verify|check|cmp/i.test(callee))
                ) {
                  hasSafeCompareCall = true;
                }
              }
            },
          });
          if (hasSafeCompareCall) return;

          if (isSecretIdentifier(test, localSecrets)) {
            const line = child.line || fnNode.line || 1;
            findings.push({
              ruleId: 'C-SEC-028',
              title: 'Cryptographic Non-Constant-Time Secret Flow & Timing Leak',
              cwe: 'CWE-208',
              owasp: 'A02:2026 - Cryptographic Failures',
              severity: 'HIGH',
              cvss: {
                score: 7.4,
                severity: 'HIGH',
                vector: 'CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N',
              },
              file: filePath,
              line,
              function: fnName,
              timingViolationType: ConstantTimeFindingType.SECRET_DEPENDENT_BRANCH,
              message: `Secret-dependent branch condition in cryptographic function '${fnName}'. Conditional execution depending on private key bits allows instruction timing, branch predictor, and cache line side-channel exploitation.`,
              remediation: `Use branchless arithmetic masking or constant-time conditional selection (e.g., Montgomery ladder, 'ct_select', 'val = (mask & a) | (~mask & b)') instead of data-dependent branching.`,
              suggestedFix: `/* Branchless conditional select */\nconst uint32_t mask = -((uint32_t)(secret_bit != 0));\nresult = (mask & branch_a) | (~mask & branch_b);`,
            });
            incrementCounter(ConstantTimeFindingType.SECRET_DEPENDENT_BRANCH);
          }
        }
      },
    });
  }

  /**
   * Audit variable-time arithmetic instructions (division / modulo on secret operands).
   */
  auditSecretArithmetic(fnNode, fnName, localSecrets, isCryptoContext, filePath, findings, incrementCounter) {
    if (!isCryptoContext && localSecrets.size === 0) return;

    walk(fnNode.body, {
      enter: (child) => {
        if (child.type === 'BinaryExpression' && (child.operator === '/' || child.operator === '%')) {
          const leftIsSecret = isSecretIdentifier(child.left, localSecrets);
          const rightIsSecret = isSecretIdentifier(child.right, localSecrets);

          if (leftIsSecret || rightIsSecret) {
            const line = child.line || fnNode.line || 1;
            findings.push({
              ruleId: 'C-SEC-028',
              title: 'Cryptographic Non-Constant-Time Secret Flow & Timing Leak',
              cwe: 'CWE-208',
              owasp: 'A02:2026 - Cryptographic Failures',
              severity: 'HIGH',
              cvss: {
                score: 7.4,
                severity: 'HIGH',
                vector: 'CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N',
              },
              file: filePath,
              line,
              function: fnName,
              timingViolationType: ConstantTimeFindingType.SECRET_DEPENDENT_ARITHMETIC,
              message: `Secret-dependent division/modulo operator '${child.operator}' in cryptographic function '${fnName}'. Modern CPU hardware dividers exhibit variable cycle latency dependent on operand bit lengths, leaking secret key information.`,
              remediation: `Replace variable-time division/modulo operations with constant-time modular reduction algorithms such as Montgomery reduction, Barrett reduction, or precomputed lookup arithmetic.`,
              suggestedFix: `/* Use constant-time Montgomery or Barrett modular reduction */`,
            });
            incrementCounter(ConstantTimeFindingType.SECRET_DEPENDENT_ARITHMETIC);
          }
        }
      },
    });
  }
}
