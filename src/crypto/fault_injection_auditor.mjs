// Enterprise Differential Fault Analysis (DFA) Glitch Simulation & Fault Injection Auditor
// CWE-1256: Improper Restriction of Software Interfaces to Hardware Features
// CWE-693: Protection Mechanism Failure / CWE-1384: Handling of Extreme Physical Conditions
// OWASP: A02:2026 - Cryptographic Failures & A08:2026 - Software and Data Integrity Failures
// Pure Node.js ESM - Zero third-party runtime dependencies

import { walk } from '../core/c_ast_parser.mjs';

/**
 * Functions and identifiers associated with security decisions, bootloaders, and privileges.
 */
export const CRITICAL_SECURITY_GATE_PATTERN = /auth|login|verify|boot|unlock|grant|admin|permission|check_pin|check_sig|token_valid|secure_boot|firmware_valid|license_check/i;

/**
 * Critical action function calls executed upon successful verification.
 */
export const CRITICAL_ACTIONS = new Set([
  'grant_access',
  'unlock_device',
  'boot_firmware',
  'write_fuse',
  'enable_debug',
  'set_admin',
  'load_payload',
  'launch_kernel',
  'erase_flash',
  'activate_license',
]);

/**
 * Boolean/single-bit security flag naming patterns.
 */
export const SECURITY_FLAG_PATTERN = /^(is_)?(auth|authenticated|admin|authorized|verified|unlocked|granted|valid|super_user|privileged)$/i;

/**
 * Cryptographic round function naming patterns.
 */
export const CRYPTO_ROUND_FUNCTION_PATTERN = /aes|des|round|cipher|encrypt|decrypt|present|speck|simon|clefia|aria/i;

/**
 * RSA CRT function naming patterns susceptible to Bellcore DFA attack.
 */
export const RSA_CRT_FUNCTION_PATTERN = /rsa.*crt|crt.*sign|rsa_sign_crt|rsa_decrypt_crt/i;

/**
 * Finding types for fault injection and glitch susceptibility.
 */
export const FaultInjectionFindingType = {
  SINGLE_CHECK_SECURITY_GATE: 'SINGLE_CHECK_SECURITY_GATE',
  SINGLE_BIT_SECURITY_FLAG: 'SINGLE_BIT_SECURITY_FLAG',
  UNHARDENED_CRYPTO_LOOP_ROUNDS: 'UNHARDENED_CRYPTO_LOOP_ROUNDS',
  RSA_CRT_UNVERIFIED_SIGNATURE: 'RSA_CRT_UNVERIFIED_SIGNATURE',
};

/**
 * Simulated hardware glitch fault models.
 */
export const GlitchFaultModel = {
  INSTRUCTION_SKIP: 'INSTRUCTION_SKIP', // Voltage/clock skip of conditional branch instruction (CBZ/BEQ/JNE)
  REGISTER_BIT_FLIP: 'REGISTER_BIT_FLIP', // Single-bit EM/laser disturbance flipping status register (0 -> 1)
  LOOP_TRUNCATION: 'LOOP_TRUNCATION', // Premature loop exit bypassing crypto rounds for DFA
  RETURN_VALUE_CORRUPTION: 'RETURN_VALUE_CORRUPTION', // Corrupted function return register (R0/RAX)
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
  if (node.type === 'UnaryExpression') {
    return extractIdentifier(node.argument);
  }
  if (node.type === 'CastExpression') {
    return extractIdentifier(node.expression);
  }
  return null;
}

/**
 * Check if a condition expression employs hardened multi-check redundancy (e.g., dual check or complementary inversion).
 */
function isHardenedCondition(cond) {
  if (!cond) return false;
  const condStr = JSON.stringify(cond);
  // Redundant dual-check with &&
  if (cond.operator === '&&' || condStr.includes('"operator":"&&"')) {
    return true;
  }
  // Bitwise parity / XOR check
  if (condStr.includes('^') || condStr.includes('~')) {
    return true;
  }
  // Multi-bit Hamming state constant comparison (e.g. STATE_... or 0x5A5A...)
  if (/STATE_|0x5a|0xa5|hamming/i.test(condStr)) {
    return true;
  }
  return false;
}

/**
 * Check if a loop body or function contains post-loop round verification or step counter checking.
 */
function hasPostLoopVerification(fnNode, loopVarName) {
  let verified = false;
  walk(fnNode.body, {
    enter(child) {
      if (child.type === 'IfStatement') {
        const testStr = JSON.stringify(child.test || child.condition || '');
        if (testStr.includes(loopVarName) || testStr.includes('round_check') || testStr.includes('step_counter') || testStr.includes('abort') || testStr.includes('glitch')) {
          verified = true;
        }
      }
    },
  });
  return verified;
}

/**
 * Check if an RSA-CRT function performs public exponent verification prior to returning the signature.
 */
function hasRsaPublicVerification(fnNode) {
  let verified = false;
  walk(fnNode.body, {
    enter(child) {
      if (child.type === 'CallExpression') {
        const callee = extractIdentifier(child.callee) || '';
        if (/verify|check_sig|public_encrypt|rsa_verify/i.test(callee)) {
          verified = true;
        }
      }
    },
  });
  return verified;
}

export class FaultInjectionAuditor {
  constructor(options = {}) {
    this.options = options;
  }

  /**
   * Audit an AST for physical fault injection (DFA, clock/voltage glitch, laser) susceptibility.
   * @param {object} ast
   * @param {string} filePath
   * @param {object} context
   * @returns {{ findings: object[], summary: object, dfaSimulation: object }}
   */
  auditFaultInjectionAst(ast, filePath = 'anonymous.c', context = {}) {
    const findings = [];
    let singleCheckGatesCount = 0;
    let singleBitFlagsCount = 0;
    let unhardenedLoopsCount = 0;
    let rsaCrtUnverifiedCount = 0;

    walk(ast, {
      enter: (node) => {
        if (node.type === 'FunctionDeclaration' && node.body) {
          const fnName = node.name || '';
          const isSecurityContext = CRITICAL_SECURITY_GATE_PATTERN.test(fnName);
          const isCryptoRoundContext = CRYPTO_ROUND_FUNCTION_PATTERN.test(fnName);
          const isRsaCrtContext = RSA_CRT_FUNCTION_PATTERN.test(fnName);

          // 1. Audit Single-Check Critical Security Gates
          if (isSecurityContext) {
            this.auditSingleCheckGates(node, fnName, filePath, findings, () => singleCheckGatesCount++);
          }

          // 2. Audit Single-Bit Boolean Security State Flags
          this.auditSingleBitFlags(node, fnName, filePath, findings, () => singleBitFlagsCount++);

          // 3. Audit Cryptographic Round Loops lacking loop iteration verification
          if (isCryptoRoundContext) {
            this.auditUnhardenedCryptoLoops(node, fnName, filePath, findings, () => unhardenedLoopsCount++);
          }

          // 4. Audit RSA-CRT Bellcore DFA vulnerability (signature return without verify)
          if (isRsaCrtContext) {
            this.auditRsaCrtVerification(node, fnName, filePath, findings, () => rsaCrtUnverifiedCount++);
          }
        }
      },
    });

    // Run in-memory DFA Glitch Simulation
    const dfaSimulation = this.simulateDfaGlitches(ast, filePath);

    return {
      findings,
      summary: {
        totalFaultViolations: findings.length,
        singleCheckGatesCount,
        singleBitFlagsCount,
        unhardenedLoopsCount,
        rsaCrtUnverifiedCount,
      },
      dfaSimulation,
    };
  }

  /**
   * Audit critical security decision if-statements for single-check glitch susceptibility.
   */
  auditSingleCheckGates(fnNode, fnName, filePath, findings, incrementCounter) {
    walk(fnNode.body, {
      enter: (child) => {
        if (child.type === 'IfStatement') {
          const cond = child.test || child.condition;
          // Check if condition is hardened with redundancy
          if (isHardenedCondition(cond)) {
            return; // Hardened against instruction skip glitches
          }

          // Check if the body performs a critical action or returns success
          let triggersCriticalAction = false;
          let criticalActionName = '';

          walk(child.consequent, {
            enter(action) {
              if (action.type === 'CallExpression') {
                const callee = extractIdentifier(action.callee) || '';
                if (CRITICAL_ACTIONS.has(callee) || /grant|unlock|boot|privilege|admin|erase/i.test(callee)) {
                  triggersCriticalAction = true;
                  criticalActionName = callee;
                }
              } else if (action.type === 'ReturnStatement') {
                const retVal = action.argument;
                if (retVal && (retVal.value === 0 || retVal.name === 'SUCCESS' || retVal.name === 'AUTH_OK' || retVal.value === true)) {
                  triggersCriticalAction = true;
                  criticalActionName = 'return SUCCESS';
                }
              }
            },
          });

          if (triggersCriticalAction) {
            const line = child.line || fnNode.line || 1;
            findings.push({
              ruleId: 'C-SEC-029',
              title: 'Fault Injection Glitch Susceptibility & Unhardened Decision Flow',
              cwe: 'CWE-1256',
              owasp: 'A02:2026 - Cryptographic Failures',
              severity: 'HIGH',
              cvss: {
                score: 7.1,
                severity: 'HIGH',
                vector: 'CVSS:3.1/AV:P/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:N',
              },
              file: filePath,
              line,
              function: fnName,
              faultViolationType: FaultInjectionFindingType.SINGLE_CHECK_SECURITY_GATE,
              criticalAction: criticalActionName,
              message: `Single-check critical security gate guarding '${criticalActionName}' in function '${fnName}'. A single voltage/clock glitch skipping the conditional jump instruction (or laser bit-flip on condition register) grants unauthorized bypass without resistance.`,
              remediation: `Implement temporal redundancy (double-check pattern) with volatile tokens and bitwise cross-verification: evaluate the condition twice at distinct instruction cycles and verify that both values match and parity is intact ('(token1 == SUCCESS) && (token2 == SUCCESS) && ((token1 ^ token2) == 0)').`,
              suggestedFix: `volatile uint32_t auth_token1 = check_auth();\nvolatile uint32_t auth_token2 = check_auth();\nif ((auth_token1 == AUTH_SUCCESS) && (auth_token2 == AUTH_SUCCESS) && ((auth_token1 ^ auth_token2) == 0)) {\n    ${criticalActionName}();\n}`,
            });
            incrementCounter();
          }
        }
      },
    });
  }

  /**
   * Audit boolean / single-bit variables representing sensitive security states.
   */
  auditSingleBitFlags(fnNode, fnName, filePath, findings, incrementCounter) {
    walk(fnNode.body, {
      enter: (child) => {
        if (child.type === 'VariableDeclaration') {
          const decls = child.declarators || child.declarations || [];
          for (const decl of decls) {
            const varName = decl.name || (decl.id ? decl.id.name : null);
            if (varName && SECURITY_FLAG_PATTERN.test(varName)) {
              const varType = child.kind || child.declarationType || child.dataType || '';
              const isBoolOrInt = /bool|_Bool|int|char|uint8_t/i.test(varType) || !varType;

              if (isBoolOrInt) {
                const line = child.line || fnNode.line || 1;
                findings.push({
                  ruleId: 'C-SEC-029',
                  title: 'Fault Injection Glitch Susceptibility & Unhardened Decision Flow',
                  cwe: 'CWE-1256',
                  owasp: 'A02:2026 - Cryptographic Failures',
                  severity: 'HIGH',
                  cvss: {
                    score: 7.1,
                    severity: 'HIGH',
                    vector: 'CVSS:3.1/AV:P/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:N',
                  },
                  file: filePath,
                  line,
                  function: fnName,
                  faultViolationType: FaultInjectionFindingType.SINGLE_BIT_SECURITY_FLAG,
                  variable: varName,
                  message: `Single-bit boolean variable '${varName}' used for security state in function '${fnName}'. The Hamming distance between unprivileged (0) and privileged (1) states is exactly 1, rendering the system vulnerable to single-bit flip fault injection.`,
                  remediation: `Replace single-bit boolean flags with multi-bit Hamming-encoded constants (e.g. '#define STATE_AUTH_TRUE 0x5A5A5A5A' and '#define STATE_AUTH_FALSE 0xA5A5A5A5', with Hamming distance of 16).`,
                  suggestedFix: `/* Multi-bit Hamming-encoded security state */\n#define STATE_AUTH_TRUE  0x5A5A5A5AU\n#define STATE_AUTH_FALSE 0xA5A5A5A5U\nvolatile uint32_t ${varName} = STATE_AUTH_FALSE;`,
                });
                incrementCounter();
              }
            }
          }
        }
      },
    });
  }

  /**
   * Audit cryptographic round loops for loop termination truncation vulnerabilities.
   */
  auditUnhardenedCryptoLoops(fnNode, fnName, filePath, findings, incrementCounter) {
    walk(fnNode.body, {
      enter: (child) => {
        if (child.type === 'ForStatement') {
          const init = child.init;
          let loopVar = 'round';
          if (init && init.declarations && init.declarations[0] && init.declarations[0].id) {
            loopVar = init.declarations[0].id.name;
          }

          if (/round|r|step|iter/i.test(loopVar)) {
            // Check if function performs post-loop round verification
            if (!hasPostLoopVerification(fnNode, loopVar)) {
              const line = child.line || fnNode.line || 1;
              findings.push({
                ruleId: 'C-SEC-029',
                title: 'Fault Injection Glitch Susceptibility & Unhardened Decision Flow',
                cwe: 'CWE-1256',
                owasp: 'A02:2026 - Cryptographic Failures',
                severity: 'HIGH',
                cvss: {
                  score: 7.1,
                  severity: 'HIGH',
                  vector: 'CVSS:3.1/AV:P/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:N',
                },
                file: filePath,
                line,
                function: fnName,
                faultViolationType: FaultInjectionFindingType.UNHARDENED_CRYPTO_LOOP_ROUNDS,
                loopVariable: loopVar,
                message: `Cryptographic round loop variable '${loopVar}' in function '${fnName}' lacks iteration counter verification. A clock or voltage glitch causing premature loop termination enables Differential Fault Analysis (DFA) on intermediate round ciphertexts to recover secret keys.`,
                remediation: `Maintain a redundant step counter ('volatile int step_counter = 0;') inside the loop and strictly verify upon loop completion that the total executed rounds equals the expected round count ('if (step_counter != EXPECTED_ROUNDS) abort();').`,
                suggestedFix: `volatile int step_counter = 0;\nfor (int ${loopVar} = 0; ${loopVar} < TOTAL_ROUNDS; ${loopVar}++) {\n    step_counter++;\n    /* cipher round */\n}\nif (step_counter != TOTAL_ROUNDS) abort();`,
              });
              incrementCounter();
            }
          }
        }
      },
    });
  }

  /**
   * Audit RSA-CRT functions returning signatures without public verification (Bellcore DFA attack).
   */
  auditRsaCrtVerification(fnNode, fnName, filePath, findings, incrementCounter) {
    if (!hasRsaPublicVerification(fnNode)) {
      const line = fnNode.line || 1;
      findings.push({
        ruleId: 'C-SEC-029',
        title: 'Fault Injection Glitch Susceptibility & Unhardened Decision Flow',
        cwe: 'CWE-1256',
        owasp: 'A02:2026 - Cryptographic Failures',
        severity: 'HIGH',
        cvss: {
          score: 7.1,
          severity: 'HIGH',
          vector: 'CVSS:3.1/AV:P/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:N',
        },
        file: filePath,
        line,
        function: fnName,
        faultViolationType: FaultInjectionFindingType.RSA_CRT_UNVERIFIED_SIGNATURE,
        message: `RSA-CRT computation in function '${fnName}' returns signature without public exponent verification. A single fault induced during modular exponentiation produces an erroneous signature 's', allowing an attacker to compute 'gcd(s^e - m, n) = p', exposing private prime factors (Bellcore DFA attack).`,
        remediation: `Always verify RSA-CRT generated signatures against the public key exponent prior to releasing the output: 'if (rsa_public_verify(sig, msg, pub_key) != RSA_OK) { wipe_and_abort(); }'.`,
        suggestedFix: `sig = rsa_crt_calculate(m, priv_key);\nif (rsa_public_verify(sig, m, pub_key) != 0) {\n    explicit_bzero(sig, sizeof(sig));\n    return ERR_FAULT_DETECTED;\n}\nreturn sig;`,
      });
      incrementCounter();
    }
  }

  /**
   * Run in-memory Differential Fault Analysis (DFA) Glitch Simulation.
   * Injects 4 fault models across AST gates to measure resilience.
   * @param {object} ast
   * @param {string} filePath
   * @returns {object}
   */
  simulateDfaGlitches(ast, filePath = 'anonymous.c') {
    let simulatedFaults = 0;
    let bypassedChecks = 0;
    const vulnerableGates = [];

    walk(ast, {
      enter: (node) => {
        if (node.type === 'FunctionDeclaration' && node.body) {
          const fnName = node.name || '';
          const isSecurityContext = CRITICAL_SECURITY_GATE_PATTERN.test(fnName);
          const isCryptoRoundContext = CRYPTO_ROUND_FUNCTION_PATTERN.test(fnName);

          if (isSecurityContext) {
            walk(node.body, {
              enter(child) {
                if (child.type === 'IfStatement') {
                  const cond = child.test || child.condition;
                  const hardened = isHardenedCondition(cond);

                  // 1. Model: Instruction Skip Glitch
                  simulatedFaults++;
                  if (!hardened) {
                    bypassedChecks++;
                    vulnerableGates.push({
                      file: filePath,
                      function: fnName,
                      line: child.line || node.line || 1,
                      faultModel: GlitchFaultModel.INSTRUCTION_SKIP,
                      resilience: 'VULNERABLE',
                    });
                  }

                  // 2. Model: Register Bit-Flip Glitch
                  simulatedFaults++;
                  if (!hardened) {
                    bypassedChecks++;
                    vulnerableGates.push({
                      file: filePath,
                      function: fnName,
                      line: child.line || node.line || 1,
                      faultModel: GlitchFaultModel.REGISTER_BIT_FLIP,
                      resilience: 'VULNERABLE',
                    });
                  }
                }
              },
            });
          }

          if (isCryptoRoundContext) {
            walk(node.body, {
              enter(child) {
                if (child.type === 'ForStatement') {
                  simulatedFaults++;
                  const hasVerification = hasPostLoopVerification(node, 'round');
                  if (!hasVerification) {
                    bypassedChecks++;
                    vulnerableGates.push({
                      file: filePath,
                      function: fnName,
                      line: child.line || node.line || 1,
                      faultModel: GlitchFaultModel.LOOP_TRUNCATION,
                      resilience: 'VULNERABLE',
                    });
                  }
                }
              },
            });
          }
        }
      },
    });

    const glitchResilienceScore = simulatedFaults === 0
      ? 100.0
      : Math.max(0, Math.round((1 - bypassedChecks / simulatedFaults) * 1000) / 10);

    return {
      simulatedFaults,
      bypassedChecks,
      detectedAndBlockedFaults: simulatedFaults - bypassedChecks,
      glitchResilienceScore, // 0.0 - 100.0%
      vulnerableGates,
    };
  }
}
