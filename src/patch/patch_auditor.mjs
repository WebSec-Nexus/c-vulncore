// Enterprise Binary Hotpatch & Trampoline Invariant Auditor
// Pure Node.js ESM - Zero third-party runtime dependencies

import { PatchTargetArch, PatchType } from './patch_synthesizer.mjs';

export const PatchAuditFindingType = Object.freeze({
  DISPLACEMENT_OVERFLOW: 'DISPLACEMENT_OVERFLOW',
  REGISTER_CLOBBER: 'REGISTER_CLOBBER',
  DISPLACED_RIP_RELATIVE_UNRELOCATED: 'DISPLACED_RIP_RELATIVE_UNRELOCATED',
  MISSING_FALLBACK_HANDLER: 'MISSING_FALLBACK_HANDLER',
  INSTRUCTION_ALIGNMENT_FAULT: 'INSTRUCTION_ALIGNMENT_FAULT',
  SPATIAL_OVERLAP: 'SPATIAL_OVERLAP',
});

export class PatchAuditor {
  constructor(options = {}) {
    this.options = options;
  }

  /**
   * Audit a synthesized hotpatch object for safety invariants.
   *
   * @param {Object} patch - Hotpatch object from PatchSynthesizer
   * @returns {Object} Audit report with list of violations
   */
  auditPatch(patch) {
    const violations = [];
    const arch = patch.arch || PatchTargetArch.X86_64;

    // 1. Instruction Alignment Check
    if (arch === PatchTargetArch.ARM64) {
      if (patch.hookOffset % 4 !== 0) {
        violations.push({
          type: PatchAuditFindingType.INSTRUCTION_ALIGNMENT_FAULT,
          severity: 'HIGH',
          message: `ARM64 hook target offset 0x${patch.hookOffset.toString(16)} is not 4-byte aligned`,
        });
      }
      if (patch.caveOffset && patch.caveOffset % 4 !== 0) {
        violations.push({
          type: PatchAuditFindingType.INSTRUCTION_ALIGNMENT_FAULT,
          severity: 'HIGH',
          message: `ARM64 cave offset 0x${patch.caveOffset.toString(16)} is not 4-byte aligned`,
        });
      }
    }

    // 2. Relative Displacement Check (x86_64)
    if (arch === PatchTargetArch.X86_64 && patch.caveOffset) {
      const nextInstr = patch.hookOffset + 5;
      const disp = patch.caveOffset - nextInstr;
      if (disp < -0x80000000 || disp > 0x7fffffff) {
        if (!patch.hookBytes || patch.hookBytes.length < 12) {
          violations.push({
            type: PatchAuditFindingType.DISPLACEMENT_OVERFLOW,
            severity: 'CRITICAL',
            message: `Hook displacement (${disp}) exceeds signed 32-bit relative jump range without 64-bit indirect trampoline`,
          });
        }
      }
    }

    // 3. Register Preservation & Clobber Analysis (x86_64)
    if (arch === PatchTargetArch.X86_64) {
      if (patch.prologueBytes && patch.epilogueBytes) {
        let pushCount = 0;
        let popCount = 0;
        for (const b of patch.prologueBytes) {
          if ((b >= 0x50 && b <= 0x57) || b === 0x9c) pushCount++;
        }
        for (const b of patch.epilogueBytes) {
          if ((b >= 0x58 && b <= 0x5f) || b === 0x9d) popCount++;
        }
        if (pushCount !== popCount) {
          violations.push({
            type: PatchAuditFindingType.REGISTER_CLOBBER,
            severity: 'HIGH',
            message: `Asymmetric register stack push/pop count in trampoline (${pushCount} pushes vs ${popCount} pops)`,
          });
        }
      } else if (patch.trampolineBytes) {
        const tb = patch.trampolineBytes;
        let pushCount = 0;
        let popCount = 0;
        for (let i = 0; i < tb.length; i++) {
          const b = tb[i];
          if ((b >= 0x50 && b <= 0x57) || b === 0x9c) pushCount++;
          if ((b >= 0x58 && b <= 0x5f) || b === 0x9d) popCount++;
        }
        if (pushCount > 0 && pushCount !== popCount) {
          violations.push({
            type: PatchAuditFindingType.REGISTER_CLOBBER,
            severity: 'HIGH',
            message: `Asymmetric register stack push/pop count in trampoline (${pushCount} pushes vs ${popCount} pops)`,
          });
        }
      }
    }

    // 4. Displaced RIP-Relative Instruction Relocation Check
    if (arch === PatchTargetArch.X86_64 && patch.displacedBytes) {
      const db = patch.displacedBytes;
      // Scan for RIP-relative addressing pattern: ModR/M byte where (mod == 00 && rm == 101 => 0x05)
      // e.g., 48 8b 05 <disp32> (mov rax, [rip+disp32])
      for (let i = 0; i < db.length - 4; i++) {
        if ((db[i] === 0x48 || db[i] === 0x4c || db[i] === 0x8b || db[i] === 0x89) && db[i + 1] === 0x05) {
          violations.push({
            type: PatchAuditFindingType.DISPLACED_RIP_RELATIVE_UNRELOCATED,
            severity: 'CRITICAL',
            message: `Displaced instruction contains uncalibrated RIP-relative operand at offset +${i}; executing in cave will read incorrect memory`,
          });
          break;
        }
      }
    }

    // 5. Fallback Handler Integrity
    if (patch.type === PatchType.BOUNDS_CLAMP_HOOK && !patch.hasFallback) {
      violations.push({
        type: PatchAuditFindingType.MISSING_FALLBACK_HANDLER,
        severity: 'HIGH',
        message: 'Bounds clamping hotpatch lacks safe fallback recovery trampoline',
      });
    }

    return {
      patchId: patch.id,
      valid: violations.length === 0,
      violationCount: violations.length,
      violations,
    };
  }

  /**
   * Scan C/C++ AST for vulnerable or dangerous manual hotpatching / trampoline patterns in source code.
   * Detects unchecked mprotect hooks, missing restore protection, or unvalidated jump trampolines.
   */
  auditAst(ast, filePath, context = {}) {
    const findings = [];
    if (!ast || !ast.body) return { findings, summary: { auditedHooks: 0 } };

    let auditedHooks = 0;

    const visit = (node) => {
      if (!node) return;

      // Check for manual memory hook functions (mprotect W+X without restore or raw trampoline writes)
      if (node.type === 'FunctionDeclaration' || node.type === 'FunctionDefinition') {
        const funcName = node.name || '';
        const lowerName = funcName.toLowerCase();
        if (
          lowerName.includes('hotpatch') ||
          lowerName.includes('hook_trampoline') ||
          lowerName.includes('install_hook') ||
          lowerName.includes('binary_patch')
        ) {
          auditedHooks++;
          let hasMprotect = false;
          let hasRestoreProtection = false;
          let hasFallbackCheck = false;

          const inspectBlock = (stmt) => {
            if (!stmt) return;
            if (stmt.type === 'CallExpression') {
              const callee = stmt.callee?.name || '';
              if (callee === 'mprotect') {
                if (hasMprotect) hasRestoreProtection = true;
                else hasMprotect = true;
              }
              if (callee.includes('fallback') || callee.includes('recover') || callee.includes('error')) {
                hasFallbackCheck = true;
              }
            }
            if (stmt.type === 'IfStatement') {
              hasFallbackCheck = true;
            }
            for (const key of Object.keys(stmt)) {
              if (stmt[key] && typeof stmt[key] === 'object') {
                if (Array.isArray(stmt[key])) {
                  for (const child of stmt[key]) inspectBlock(child);
                } else {
                  inspectBlock(stmt[key]);
                }
              }
            }
          };

          inspectBlock(node.body);

          if (hasMprotect && !hasRestoreProtection) {
            findings.push({
              ruleId: 'C-SEC-023',
              title: 'Hotpatch Trampoline Memory Permission Leak (W+X not restored)',
              line: node.line || 1,
              file: filePath,
              cwe: 'CWE-119',
              severity: 'HIGH',
              cvss: {
                score: 7.8,
                severity: 'HIGH',
                vector: 'CVSS:3.1/AV:L/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N',
              },
              message: `Hook installation in '${funcName}' sets W+X page permissions via mprotect without re-enabling write protection (R+X). Leaves memory vulnerable to code injection.`,
              snippet: context.getLineText ? context.getLineText(node.line || 1) : '',
            });
          }

          if (!hasFallbackCheck) {
            findings.push({
              ruleId: 'C-SEC-023',
              title: 'Hotpatch Trampoline Lacks Fallback Recovery Path',
              line: node.line || 1,
              file: filePath,
              cwe: 'CWE-682',
              severity: 'MEDIUM',
              cvss: {
                score: 6.5,
                severity: 'MEDIUM',
                vector: 'CVSS:3.1/AV:L/AC:L/PR:N/UI:N/S:U/C:N/I:H/A:L',
              },
              message: `Hotpatch routine '${funcName}' does not provide an exception recovery or fallback trampoline when condition checking fails.`,
              snippet: context.getLineText ? context.getLineText(node.line || 1) : '',
            });
          }
        }
      }

      for (const k of Object.keys(node)) {
        if (node[k] && typeof node[k] === 'object') {
          if (Array.isArray(node[k])) {
            for (const c of node[k]) visit(c);
          } else {
            visit(node[k]);
          }
        }
      }
    };

    visit(ast);

    return {
      findings,
      summary: {
        auditedHooks,
        hotpatchViolations: findings.length,
      },
    };
  }
}
