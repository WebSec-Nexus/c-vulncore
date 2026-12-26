// Enterprise Linux Kernel eBPF JIT & Privilege Boundary Auditor
// Pure Node.js ESM - Zero third-party runtime dependencies
// Analyzes JIT constant blinding (BPF_JIT_BLIND_CONSTANTS), unprivileged helper access, and speculative JIT hazards

import { walk } from '../core/c_ast_parser.mjs';

/**
 * Restricted Linux Kernel eBPF Helper Functions requiring CAP_BPF / CAP_SYS_ADMIN
 */
export const RESTRICTED_BPF_HELPERS = new Set([
  'bpf_probe_read',
  'bpf_probe_read_kernel',
  'bpf_probe_read_user',
  'bpf_probe_read_str',
  'bpf_probe_read_kernel_str',
  'bpf_probe_read_user_str',
  'bpf_probe_write_user',
  'bpf_trace_printk',
  'bpf_override_return',
  'bpf_sys_bpf',
  'bpf_copy_from_user',
]);

/**
 * Known JIT Spray Shellcode / NOP sled immediate patterns (32-bit hex)
 */
export const SUSPECT_JIT_CONSTANTS = new Set([
  0x90909090, // x86 NOP sled (nop; nop; nop; nop)
  0xcccccccc, // x86 INT3 breakpoint sled
  0x0f05,     // x86_64 syscall
  0xcd80,     // x86 int 0x80
  0xd4400001, // ARM64 svc #0
]);

/**
 * eBPF JIT Finding Types
 */
export const EbpfJitFindingType = Object.freeze({
  UNPRIVILEGED_RESTRICTED_HELPER: 'UNPRIVILEGED_RESTRICTED_HELPER',
  UNBLINDED_JIT_CONSTANT_SPRAY: 'UNBLINDED_JIT_CONSTANT_SPRAY',
  KERNEL_POINTER_MAP_LEAK: 'KERNEL_POINTER_MAP_LEAK',
  SPECULATIVE_JIT_ARRAY_HAZARD: 'SPECULATIVE_JIT_ARRAY_HAZARD',
});

export class EbpfJitAuditor {
  constructor(options = {}) {
    this.options = options;
  }

  /**
   * Audit an array of decoded eBPF instructions for JIT constant blinding and privilege violations.
   *
   * @param {Array<object>} instructions - Decoded eBPF instructions
   * @param {object} context - Execution context (e.g. unprivileged: boolean)
   * @returns {object} JIT audit report
   */
  auditInstructions(instructions, context = {}) {
    const violations = [];
    const isUnprivileged = context.unprivileged ?? true;

    for (let i = 0; i < instructions.length; i++) {
      const insn = instructions[i];
      const imm = insn.imm;

      // 1. JIT Constant Blinding Check (BPF_JIT_BLIND_CONSTANTS)
      if (SUSPECT_JIT_CONSTANTS.has(imm >>> 0) || SUSPECT_JIT_CONSTANTS.has(imm)) {
        violations.push({
          type: EbpfJitFindingType.UNBLINDED_JIT_CONSTANT_SPRAY,
          pc: i,
          imm,
          message: `Unblinded executable immediate constant 0x${(imm >>> 0).toString(16)} detected at insn ${i}. Susceptible to eBPF JIT spraying attacks without BPF_JIT_BLIND_CONSTANTS.`,
        });
      }

      // Check helper calls (BPF_CALL)
      const cls = insn.opcode & 0x07;
      const op = insn.opcode & 0xf0;
      if (cls === 0x05 && op === 0x80) { // BPF_JMP | BPF_CALL
        const helperId = insn.imm;
        // Helper 4: bpf_probe_read, Helper 6: bpf_trace_printk, Helper 36: bpf_probe_write_user, Helper 58: bpf_override_return
        if (isUnprivileged && (helperId === 4 || helperId === 6 || helperId === 36 || helperId === 58)) {
          violations.push({
            type: EbpfJitFindingType.UNPRIVILEGED_RESTRICTED_HELPER,
            pc: i,
            helperId,
            message: `Unprivileged eBPF program calls restricted kernel helper (ID ${helperId}). Requires CAP_BPF / CAP_SYS_ADMIN privilege boundary.`,
          });
        }
      }
    }

    return {
      valid: violations.length === 0,
      violations,
      unblindedConstants: violations.filter((v) => v.type === EbpfJitFindingType.UNBLINDED_JIT_CONSTANT_SPRAY).length,
      privilegeViolations: violations.filter((v) => v.type === EbpfJitFindingType.UNPRIVILEGED_RESTRICTED_HELPER).length,
    };
  }

  /**
   * Audit C/C++ AST for eBPF JIT vulnerabilities, unblinded constants, and unprivileged privilege escalation.
   */
  auditAst(ast, filePath, context = {}) {
    const findings = [];
    if (!ast || !ast.body) return { findings, summary: { auditedPrograms: 0 } };

    let auditedPrograms = 0;
    let privilegeViolations = 0;
    let unblindedConstants = 0;
    let speculativeHazards = 0;

    const source = context.source || '';
    const isPrivilegedSource =
      source.includes('CAP_SYS_ADMIN') ||
      source.includes('CAP_BPF') ||
      source.includes('capable(');

    walk(ast, {
      enter(node) {
        if (node.type === 'FunctionDeclaration' || node.type === 'FunctionDefinition') {
          const fnName = node.name || '';
          const lowerName = fnName.toLowerCase();
          const isEbpf =
            lowerName.startsWith('bpf_') ||
            lowerName.startsWith('xdp_') ||
            lowerName.startsWith('tc_') ||
            source.includes('SEC(') ||
            source.includes('<linux/bpf.h>');

          if (!isEbpf) return;
          auditedPrograms++;

          // Check if function or context has explicit capability validation
          let hasCapableCall = false;
          walk(node, {
            enter(child) {
              if (child.type === 'Identifier' && child.name === 'capable') {
                hasCapableCall = true;
              }
            },
          });

          // Scan body for restricted helpers, unblinded constants, and speculative map access
          const scanNode = (stmt) => {
            if (!stmt) return;

            // 1. Restricted Helper Call
            if (stmt.type === 'CallExpression') {
              const callee = stmt.callee?.name || '';
              if (RESTRICTED_BPF_HELPERS.has(callee)) {
                if (!hasCapableCall) {
                  privilegeViolations++;
                  findings.push({
                    ruleId: 'C-SEC-027',
                    title: 'eBPF JIT Privilege Boundary: Restricted Helper Invocation in Unprivileged Context',
                    line: stmt.line || node.line || 1,
                    file: filePath,
                    cwe: 'CWE-862',
                    severity: 'HIGH',
                    cvss: {
                      score: 7.8,
                      severity: 'HIGH',
                      vector: 'CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:C/C:H/I:N/A:N',
                    },
                    message: `eBPF function '${fnName}' invokes restricted kernel helper '${callee}()' without verifying CAP_BPF / CAP_SYS_ADMIN capabilities. Unprivileged users cannot invoke kernel probe/trace helpers.`,
                    remediation: `Gate program loading with 'capable(CAP_BPF)' or compile under a privileged root daemon.`,
                  });
                }
              }
            }

            // 2. Unblinded JIT Spray Constant (e.g. 0x90909090 or shellcode literals)
            if (stmt.type === 'Literal') {
              let uval = null;
              if (typeof stmt.value === 'number') {
                uval = stmt.value >>> 0;
              } else if (typeof stmt.value === 'string' && stmt.value.startsWith('0x')) {
                uval = parseInt(stmt.value, 16) >>> 0;
              } else if (typeof stmt.raw === 'string' && stmt.raw.startsWith('0x')) {
                uval = parseInt(stmt.raw, 16) >>> 0;
              }

              if (uval !== null && (SUSPECT_JIT_CONSTANTS.has(uval) || uval === 0x90909090 || uval === 0xcccccccc)) {
                unblindedConstants++;
                findings.push({
                  ruleId: 'C-SEC-027',
                  title: 'eBPF JIT Spray Hazard: Unblinded Executable Immediate Constant (BPF_JIT_BLIND_CONSTANTS)',
                  line: stmt.line || node.line || 1,
                  file: filePath,
                  cwe: 'CWE-200',
                  severity: 'HIGH',
                  cvss: {
                    score: 7.8,
                    severity: 'HIGH',
                    vector: 'CVSS:3.1/AV:L/AC:H/PR:L/UI:N/S:C/C:H/I:H/A:N',
                  },
                  message: `Executable immediate constant 0x${uval.toString(16)} embedded in eBPF program without constant blinding. May be exploited for JIT spray arbitrary code execution.`,
                  remediation: `Enable kernel 'net.core.bpf_jit_harden=2' and blind immediate values using random mask: val = (IMM ^ KEY) ^ KEY.`,
                });
              }
            }

            // 3. Speculative eBPF Map/Array Indexing without barrier
            if (stmt.type === 'MemberExpression' && stmt.computed) {
              const objName = stmt.object?.name || '';
              if (objName.includes('map') || objName.includes('table') || objName.includes('array')) {
                // Check if nospec barrier is present in file
                if (!source.includes('array_index_nospec') && !source.includes('bpf_speculation_barrier')) {
                  speculativeHazards++;
                  findings.push({
                    ruleId: 'C-SEC-027',
                    title: 'eBPF JIT Speculative Execution: Unmasked Array Indexing Hazard',
                    line: stmt.line || node.line || 1,
                    file: filePath,
                    cwe: 'CWE-200',
                    severity: 'MEDIUM',
                    cvss: {
                      score: 6.5,
                      severity: 'MEDIUM',
                      vector: 'CVSS:3.1/AV:L/AC:H/PR:L/UI:N/S:U/C:H/I:N/A:N',
                    },
                    message: `eBPF array access on '${objName}' lacks speculative bounds sanitization. Vulnerable to speculative bounds check bypass in JIT compiled code.`,
                    remediation: `Sanitize array index using 'array_index_nospec(idx, max_entries)' or insert 'bpf_speculation_barrier()'.`,
                  });
                }
              }
            }

            for (const k of Object.keys(stmt)) {
              if (stmt[k] && typeof stmt[k] === 'object') {
                if (Array.isArray(stmt[k])) {
                  for (const c of stmt[k]) scanNode(c);
                } else {
                  scanNode(stmt[k]);
                }
              }
            }
          };

          scanNode(node.body);
        }
      },
    });

    return {
      findings,
      summary: {
        auditedPrograms,
        privilegeViolations,
        unblindedConstants,
        speculativeHazards,
      },
    };
  }
}
