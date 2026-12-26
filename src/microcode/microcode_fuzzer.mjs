// Enterprise Microcode Hardware Fault & Transient Architectural Subsystem: Microcode Fuzzer
// Simulates Instruction Skipping, Voltage-Droop Register Bit Flips, and Serialization Omissions
// CWE-1256: Basics of Physical Fault Injection
// CWE-1037: Processor Operation after Soft Reset or Fault
// OWASP: A02:2026 - Cryptographic Failures & A08:2026 - Software and Data Integrity Failures
// Pure Node.js ESM - Zero third-party runtime dependencies

import { walk } from '../core/c_ast_parser.mjs';

/**
 * Microcode Fault Finding Types.
 */
export const MicrocodeFaultType = {
  TRANSIENT_INSTRUCTION_SKIP: 'TRANSIENT_INSTRUCTION_SKIP',
  VOLTAGE_DROOP_REGISTER_FLIP: 'VOLTAGE_DROOP_REGISTER_FLIP',
  MICROCODE_SERIALIZATION_OMISSION: 'MICROCODE_SERIALIZATION_OMISSION',
  UNPROTECTED_MSR_SEQUENCE: 'UNPROTECTED_MSR_SEQUENCE',
};

/**
 * Target Microarchitecture Types.
 */
export const MicrocodeArchType = {
  X86_64: 'X86_64',
  ARM64: 'ARM64',
  RISCV: 'RISCV',
  GENERIC_HW: 'GENERIC_HW',
};

const CRITICAL_ASM_OPERATIONS = /wrmsr|rdmsr|mov\s+cr[0-4]|sysenter|sysexit|xsetbv|vmcall|vmlaunch|vmresume|invlpg|invvpid|invept|smc|hvc|msr\s+sctlr|msr\s+ttbr/i;
const SPECULATIVE_SERIALIZATION_BARRIERS = /lfence|cpuid|isb|dsb\s+sy|dsb\s+ish|csdb|__builtin_ia32_lfence|instruction_barrier|memory_barrier/i;
const CRYPTO_ASM_INSTRUCTIONS = /aesenc|aesdec|aesenclast|aesdeclast|sha256rnds2|sha1rnds4|pclmulqdq|vaesenc|vsha256/i;
const CANARY_VALIDATION_PATTERNS = /canary|fault_check|integrity_assert|guard_val|redundant_exec|verify_hw_state/i;

function stripComment(str) {
  return (str || '').replace(/\/\/.*|\/\*[\s\S]*?\*\//g, '');
}

function walkTree(node, callback) {
  walk(node, {
    enter(child) {
      if (child && child.type) {
        callback(child);
      }
    },
  });
}

function exprToString(node) {
  if (!node) return '';
  if (typeof node === 'string') return node;
  if (node.type === 'Identifier') return node.name || '';
  if (node.type === 'Literal') return String(node.value !== undefined ? node.value : '');
  if (node.type === 'BinaryExpression') {
    return `${exprToString(node.left)} ${node.operator || ''} ${exprToString(node.right)}`;
  }
  if (node.type === 'CallExpression') {
    const callee = node.callee ? (node.callee.name || exprToString(node.callee)) : '';
    const rawArgs = node.args || node.arguments || [];
    const args = rawArgs.map(exprToString).join(', ');
    return `${callee}(${args})`;
  }
  if (node.type === 'MemberExpression') {
    const op = node.pointerDeref ? '->' : '.';
    return `${exprToString(node.object)}${op}${exprToString(node.property)}`;
  }
  if (node.type === 'ArrayAccessExpression') {
    return `${exprToString(node.object)}[${exprToString(node.index)}]`;
  }
  if (node.type === 'UnaryExpression') {
    return `${node.operator || ''}${exprToString(node.argument)}`;
  }
  return '';
}

export class MicrocodeFuzzer {
  constructor(options = {}) {
    this.options = options;
  }

  detectArch(sourceText = '') {
    if (/wrmsr|rdmsr|cr[0-4]|sysenter|xsetbv|lfence|vmcall/i.test(sourceText)) {
      return MicrocodeArchType.X86_64;
    }
    if (/smc|hvc|sctlr|isb|dsb|csdb|wfi/i.test(sourceText)) {
      return MicrocodeArchType.ARM64;
    }
    if (/sret|mret|wfi|fence\.i|csr[rwsc]/i.test(sourceText)) {
      return MicrocodeArchType.RISCV;
    }
    return MicrocodeArchType.GENERIC_HW;
  }

  auditMicrocodeGadgetsAst(ast, filePath = 'anonymous.c', context = {}) {
    const findings = [];
    const summary = {
      microcodeAudited: true,
      totalMicrocodeViolations: 0,
      instructionSkipSusceptible: 0,
      voltageDroopSusceptible: 0,
      serializationOmissions: 0,
      unprotectedMsrSequences: 0,
      detectedArch: MicrocodeArchType.GENERIC_HW,
      glitchVulnerabilityScore: 0.0,
    };

    if (!ast) return { findings, summary };

    const sourceText = context.source || '';
    const rawLines = context.lines || sourceText.split(/\r?\n/);
    const lines = rawLines.map(stripComment);

    summary.detectedArch = this.detectArch(sourceText);

    const functions = [];
    walkTree(ast, (node) => {
      if (node.type === 'FunctionDeclaration') {
        functions.push(node);
      }
    });

    for (const fn of functions) {
      const fnName = fn.name || 'anonymous_fn';
      const fnStartLine = fn.line || 1;
      const fnEndLine = fn.endLine || (fnStartLine + 120);

      // Extract function source slice
      const fnLines = lines.slice(Math.max(0, fnStartLine - 1), fnEndLine);
      const fnText = fnLines.join('\n');

      const hasSerializationBarrier = SPECULATIVE_SERIALIZATION_BARRIERS.test(fnText);
      const hasCanaryCheck = CANARY_VALIDATION_PATTERNS.test(fnText);

      // Check 1: Inline Assembly with Critical MSR / System Register operations without serialization
      for (let i = 0; i < fnLines.length; i++) {
        const lineStr = fnLines[i];
        const lineNum = fnStartLine + i;

        if (/asm|__asm__|__asm\s+volatile/i.test(lineStr)) {
          // Check if critical MSR/CR/system register operations are in this assembly block
          const asmWindow = fnLines.slice(i, Math.min(fnLines.length, i + 8)).join('\n');
          if (CRITICAL_ASM_OPERATIONS.test(asmWindow)) {
            // Check if serialized by barrier directly before or after
            const surroundingContext = fnLines.slice(Math.max(0, i - 4), Math.min(fnLines.length, i + 10)).join('\n');
            const isProtected = SPECULATIVE_SERIALIZATION_BARRIERS.test(surroundingContext);

            if (!isProtected) {
              findings.push({
                ruleId: 'C-SEC-040',
                title: 'Transient Microcode Fault Injection Susceptibility',
                severity: 'HIGH',
                findingType: MicrocodeFaultType.UNPROTECTED_MSR_SEQUENCE,
                filePath,
                line: lineNum,
                column: 1,
                message: `Function '${fnName}' executes critical privileged CPU registers/MSR sequence without speculative serialization barrier (lfence/isb). Susceptible to transient instruction replay and voltage-droop glitching.`,
                cwe: 'CWE-1256',
                owasp: 'A02:2026 - Cryptographic Failures',
                cvss: {
                  score: 8.2,
                  severity: 'HIGH',
                  vector: 'CVSS:3.1/AV:L/AC:H/PR:N/UI:N/S:C/C:H/I:H/A:N',
                },
                functionName: fnName,
                glitchModel: 'VOLTAGE_DROOP_MSR_GLITCH',
              });
              summary.unprotectedMsrSequences++;
              summary.totalMicrocodeViolations++;
            }
          }

          // Check 2: Crypto Assembly Instructions without Fault Verification Canary or Timing Redundancy
          if (CRYPTO_ASM_INSTRUCTIONS.test(asmWindow)) {
            const surroundingCrypto = fnLines.slice(Math.max(0, i - 5), Math.min(fnLines.length, i + 15)).join('\n');
            const hasCryptoHardening = CANARY_VALIDATION_PATTERNS.test(surroundingCrypto) || SPECULATIVE_SERIALIZATION_BARRIERS.test(surroundingCrypto);

            if (!hasCryptoHardening) {
              findings.push({
                ruleId: 'C-SEC-040',
                title: 'Transient Microcode Fault Injection Susceptibility',
                severity: 'HIGH',
                findingType: MicrocodeFaultType.VOLTAGE_DROOP_REGISTER_FLIP,
                filePath,
                line: lineNum,
                column: 1,
                message: `Cryptographic assembly acceleration instruction in '${fnName}' lacks transient fault detection canaries and serialization guards. Vulnerable to differential fault analysis (DFA) round skipping.`,
                cwe: 'CWE-1256',
                owasp: 'A02:2026 - Cryptographic Failures',
                cvss: {
                  score: 8.2,
                  severity: 'HIGH',
                  vector: 'CVSS:3.1/AV:L/AC:H/PR:N/UI:N/S:C/C:H/I:H/A:N',
                },
                functionName: fnName,
                glitchModel: 'CRYPTOGRAPHIC_ROUND_GLITCH',
              });
              summary.voltageDroopSusceptible++;
              summary.totalMicrocodeViolations++;
            }
          }
        }
      }

      // Check 3: Critical Hardware State Transitions / Privilege Switches without Barrier Fencing
      if (/enter_secure_state|switch_privilege_mode|drop_root_capabilities|apply_microcode_patch|disable_smep_smap/i.test(fnName)) {
        if (!hasSerializationBarrier && !hasCanaryCheck) {
          findings.push({
            ruleId: 'C-SEC-040',
            title: 'Transient Microcode Fault Injection Susceptibility',
            severity: 'HIGH',
            findingType: MicrocodeFaultType.MICROCODE_SERIALIZATION_OMISSION,
            filePath,
            line: fnStartLine,
            column: 1,
            message: `Security-critical hardware state transition function '${fnName}' contains no microarchitectural serialization barriers. Instruction skipping faults can bypass mode transitions entirely.`,
            cwe: 'CWE-1256',
            owasp: 'A02:2026 - Cryptographic Failures',
            cvss: {
              score: 8.2,
              severity: 'HIGH',
              vector: 'CVSS:3.1/AV:L/AC:H/PR:N/UI:N/S:C/C:H/I:H/A:N',
            },
            functionName: fnName,
            glitchModel: 'PRIVILEGE_TRANSITION_SKIP',
          });
          summary.serializationOmissions++;
          summary.totalMicrocodeViolations++;
        }
      }

      // Check 4: Un-fenced instruction sequence susceptible to Transient Instruction Skip
      if (/verify_microcode_signature|validate_hw_security_state|audit_cpu_features/i.test(fnName)) {
        if (!hasSerializationBarrier || !hasCanaryCheck) {
          const hasExisting = findings.some((f) => f.line === fnStartLine && f.ruleId === 'C-SEC-040');
          if (!hasExisting) {
            findings.push({
              ruleId: 'C-SEC-040',
              title: 'Transient Microcode Fault Injection Susceptibility',
              severity: 'HIGH',
              findingType: MicrocodeFaultType.TRANSIENT_INSTRUCTION_SKIP,
              filePath,
              line: fnStartLine,
              column: 1,
              message: `CPU microcode verification routine '${fnName}' lacks execution sequence canaries and serializing fences. A transient glitch pulse can skip the verification result.`,
              cwe: 'CWE-1256',
              owasp: 'A02:2026 - Cryptographic Failures',
              cvss: {
                score: 8.2,
                severity: 'HIGH',
                vector: 'CVSS:3.1/AV:L/AC:H/PR:N/UI:N/S:C/C:H/I:H/A:N',
              },
              functionName: fnName,
              glitchModel: 'TRANSIENT_INSTRUCTION_SKIP',
            });
            summary.instructionSkipSusceptible++;
            summary.totalMicrocodeViolations++;
          }
        }
      }
    }

    // Compute composite Glitch Vulnerability Score (GVS: 0.0 safe - 100.0 critical vulnerability)
    if (summary.totalMicrocodeViolations > 0) {
      summary.glitchVulnerabilityScore = Math.min(
        100.0,
        Math.round((summary.totalMicrocodeViolations * 28.5 + (summary.unprotectedMsrSequences * 15.0)) * 10) / 10
      );
    }

    return { findings, summary };
  }
}
