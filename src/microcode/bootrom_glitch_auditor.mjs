// Enterprise Microcode Hardware Fault & Transient Architectural Subsystem: Bootrom Glitch Auditor
// Static Symbolic Analysis of Clock-Glitch and Voltage-Droop Vulnerability Windows in Embedded BootROMs
// CWE-1256: Basics of Physical Fault Injection
// CWE-670: Always-Incorrect Control Flow Implementation
// CWE-208: Observable Timing Discrepancy
// OWASP: A02:2026 - Cryptographic Failures & A08:2026 - Software and Data Integrity Failures
// Pure Node.js ESM - Zero third-party runtime dependencies

import { walk } from '../core/c_ast_parser.mjs';

/**
 * Bootrom Glitch Finding Types.
 */
export const BootromGlitchFindingType = {
  BOOTROM_SINGLE_CHECK_GATE: 'BOOTROM_SINGLE_CHECK_GATE',
  BOOTROM_UNPROTECTED_FUSE_LOOP: 'BOOTROM_UNPROTECTED_FUSE_LOOP',
  BOOTROM_TRIVIAL_STATUS_VARIABLE: 'BOOTROM_TRIVIAL_STATUS_VARIABLE',
  BOOTROM_MISSING_TEMPORAL_JITTER: 'BOOTROM_MISSING_TEMPORAL_JITTER',
};

const BOOTROM_FUNC_PATTERNS = /boot|secure_boot|verify_image|auth_firmware|check_signature|read_fuse|unlock_jtag|enable_debug|load_kernel|bootloader/i;
const DUAL_RAIL_CHECK_PATTERNS = /check1.*check2|check_inverted|~|0x55AA55AA|0xAA55AA55|0x5A5A5A5A|0xA5A5A5A5|step_counter|step_lock|glitch_detected/i;
const JITTER_DELAY_PATTERNS = /jitter|random_delay|dummy_cycles|insert_delay|hw_rng_delay|entropy_jitter/i;
const FUSE_READ_PATTERNS = /efuse|read_fuse|fuse_bank|otp_read|hardware_fuse|security_bit/i;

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

export class BootromGlitchAuditor {
  constructor(options = {}) {
    this.options = options;
  }

  auditBootromGlitchAst(ast, filePath = 'anonymous.c', context = {}) {
    const findings = [];
    const summary = {
      bootromAudited: true,
      totalGlitchViolations: 0,
      singleCheckGates: 0,
      unprotectedFuseLoops: 0,
      trivialStatusVariables: 0,
      missingTemporalJitter: 0,
    };

    if (!ast) return { findings, summary };

    const sourceText = context.source || '';
    const rawLines = context.lines || sourceText.split(/\r?\n/);
    const lines = rawLines.map(stripComment);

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

      const fnLines = lines.slice(Math.max(0, fnStartLine - 1), fnEndLine);
      const fnText = fnLines.join('\n');

      const isBootromContext = BOOTROM_FUNC_PATTERNS.test(fnName) || /bootrom|secure_boot|efuse|rom_code/i.test(sourceText);
      if (!isBootromContext) continue;

      const hasDualRail = DUAL_RAIL_CHECK_PATTERNS.test(fnText);
      const hasJitter = JITTER_DELAY_PATTERNS.test(fnText);

      // Check 1: Single decision gate on cryptographic auth / signature check
      for (let i = 0; i < fnLines.length; i++) {
        const line = fnLines[i];
        const lineNum = fnStartLine + i;

        // Detect single check if-statement on critical signature / auth status
        // e.g. if (verify_signature() == BOOT_SUCCESS) or if (status == 0) or if (sig_ok == 1)
        if (/\bif\s*\(\s*(?:verify_|check_|validate_|auth_|sig_|status|res|ret)/i.test(line)) {
          // If the line only contains a single simple comparison and lacks redundant / inverted checks
          if (!line.includes('&&') && !line.includes('||') && !hasDualRail) {
            findings.push({
              ruleId: 'C-SEC-041',
              title: 'Bootrom Glitch Window Exposure',
              severity: 'HIGH',
              findingType: BootromGlitchFindingType.BOOTROM_SINGLE_CHECK_GATE,
              filePath,
              line: lineNum,
              column: 1,
              message: `Critical BootROM authorization decision in '${fnName}' relies on a single branch condition without dual-rail redundancy or step-locking. Vulnerable to clock glitch / voltage-droop instruction skip (B.EQ bypass).`,
              cwe: 'CWE-1256',
              owasp: 'A02:2026 - Cryptographic Failures',
              cvss: {
                score: 8.6,
                severity: 'HIGH',
                vector: 'CVSS:3.1/AV:P/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H',
              },
              functionName: fnName,
              faultModel: 'CLOCK_GLITCH_BRANCH_SKIP',
            });
            summary.singleCheckGates++;
            summary.totalGlitchViolations++;
          }
        }

        // Check 2: Trivial binary status variables (0, 1, true, false) for security authorization
        if (/\b(?:bool|int|uint8_t|int32_t)\s+(?:auth_status|boot_authorized|signature_valid|debug_unlocked|is_secure)\s*=\s*(?:0|1|false|true)\s*;/i.test(line)) {
          findings.push({
            ruleId: 'C-SEC-041',
            title: 'Bootrom Glitch Window Exposure',
            severity: 'HIGH',
            findingType: BootromGlitchFindingType.BOOTROM_TRIVIAL_STATUS_VARIABLE,
            filePath,
            line: lineNum,
            column: 1,
            message: `Security authorization variable in '${fnName}' uses trivial binary/single-bit state (0/1). Susceptible to single-bit voltage-droop fault flips. Must use high Hamming-distance multi-bit tokens (e.g., 0x55AA55AA vs 0xAA55AA55).`,
            cwe: 'CWE-1256',
            owasp: 'A02:2026 - Cryptographic Failures',
            cvss: {
              score: 8.6,
              severity: 'HIGH',
              vector: 'CVSS:3.1/AV:P/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H',
            },
            functionName: fnName,
            faultModel: 'VOLTAGE_DROOP_BIT_FLIP',
          });
          summary.trivialStatusVariables++;
          summary.totalGlitchViolations++;
        }

        // Check 3: Unprotected Fuse Readout Loop
        if (/\bfor\s*\(\s*(?:int|uint32_t|size_t)\s+\w+\s*=\s*0\s*;\s*\w+\s*<\s*\d+\s*;\s*\w+\+\+\s*\)/i.test(line)) {
          const loopWindow = fnLines.slice(i, Math.min(fnLines.length, i + 8)).join('\n');
          if (FUSE_READ_PATTERNS.test(loopWindow) && !DUAL_RAIL_CHECK_PATTERNS.test(loopWindow)) {
            findings.push({
              ruleId: 'C-SEC-041',
              title: 'Bootrom Glitch Window Exposure',
              severity: 'HIGH',
              findingType: BootromGlitchFindingType.BOOTROM_UNPROTECTED_FUSE_LOOP,
              filePath,
              line: lineNum,
              column: 1,
              message: `eFuse security reading loop in '${fnName}' lacks monotonic step counter verification or reverse accumulation. Susceptible to loop truncation or premature exit via fault injection.`,
              cwe: 'CWE-1256',
              owasp: 'A02:2026 - Cryptographic Failures',
              cvss: {
                score: 8.6,
                severity: 'HIGH',
                vector: 'CVSS:3.1/AV:P/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H',
              },
              functionName: fnName,
              faultModel: 'LOOP_COUNTER_GLITCH_TRUNCATION',
            });
            summary.unprotectedFuseLoops++;
            summary.totalGlitchViolations++;
          }
        }
      }

      // Check 4: Missing Temporal Jitter / Dummy Delays in Bootrom Authentication Routines
      if (/authenticate_firmware|verify_boot_image|execute_secure_boot/i.test(fnName)) {
        if (!hasJitter) {
          const hasExisting = findings.some((f) => f.line === fnStartLine && f.findingType === BootromGlitchFindingType.BOOTROM_MISSING_TEMPORAL_JITTER);
          if (!hasExisting) {
            findings.push({
              ruleId: 'C-SEC-041',
              title: 'Bootrom Glitch Window Exposure',
              severity: 'HIGH',
              findingType: BootromGlitchFindingType.BOOTROM_MISSING_TEMPORAL_JITTER,
              filePath,
              line: fnStartLine,
              column: 1,
              message: `Secure boot execution routine '${fnName}' exhibits deterministic execution timing without random jitter delay or dummy cycles. Attackers can deterministically synchronize EMFI/voltage glitch pulses.`,
              cwe: 'CWE-208',
              owasp: 'A02:2026 - Cryptographic Failures',
              cvss: {
                score: 8.6,
                severity: 'HIGH',
                vector: 'CVSS:3.1/AV:P/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H',
              },
              functionName: fnName,
              faultModel: 'DETERMINISTIC_GLITCH_WINDOW',
            });
            summary.missingTemporalJitter++;
            summary.totalGlitchViolations++;
          }
        }
      }
    }

    return { findings, summary };
  }
}
