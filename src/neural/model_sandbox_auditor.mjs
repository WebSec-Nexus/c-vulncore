// Enterprise Neural Weights & AI Model Sandboxing Subsystem: Model Sandbox Auditor
// Static Analysis of Custom Operators, Host Memory Isolation, and Runtime Kernel Sandboxing
// CWE-862: Missing Authorization
// CWE-119: Improper Restriction of Operations within the Bounds of a Memory Buffer
// CWE-668: Exposure of Resource to Wrong Sphere
// OWASP: A05:2026 - Security Misconfiguration & A01:2026 - Broken Access Control
// Pure Node.js ESM - Zero third-party runtime dependencies

import { walk } from '../core/c_ast_parser.mjs';

/**
 * AI Sandbox Finding Types.
 */
export const AiSandboxFindingType = {
  AI_UNSANDBOXED_CUSTOM_OP_LOAD: 'AI_UNSANDBOXED_CUSTOM_OP_LOAD',
  AI_RUNTIME_HOST_MEMORY_ESCAPE: 'AI_RUNTIME_HOST_MEMORY_ESCAPE',
  AI_UNRESTRICTED_KERNEL_SYSCALL_ESCAPE: 'AI_UNRESTRICTED_KERNEL_SYSCALL_ESCAPE',
};

const DYNAMIC_LOAD_FUNCS = /^(dlopen|LoadLibrary|LoadLibraryA|LoadLibraryW|OrtRegisterCustomOpsLibrary|register_custom_op_lib|load_operator_plugin)$/;
const SIGNATURE_VERIFY_PATTERNS = /verify_plugin|is_trusted|whitelist|allowed_plugins|signature_ok|validate_plugin_hash|verify_signature|check_signature/i;
const AI_KERNEL_FUNC_PATTERNS = /custom_op|execute_op|compute_kernel|forward_kernel|infer_op|ai_kernel|operator_kernel|plugin_execute/i;
const HOST_PTR_PATTERNS = /tensor->data|tensor\.data|p_data|host_ptr|output_buffer|out_ptr|dst_ptr|arena_ptr/i;
const SANDBOX_BOUND_PATTERNS = /sandbox|arena|validate_ptr|bounds_check|base.*limit|check_memory_bounds|ai_sandbox|in_bounds|clip_range/i;
const DANGEROUS_SYSCALL_FUNCS = /^(system|popen|execve|execvp|socket|connect|send|recv|bind|listen|chmod|chown)$/;
const SYSCALL_SANDBOX_PATTERNS = /seccomp|sandbox_allow|caps_check|has_capability|isolated_env|sandbox_mode/i;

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

export class ModelSandboxAuditor {
  constructor(options = {}) {
    this.options = options;
  }

  auditModelSandboxAst(ast, filePath = 'anonymous.c', context = {}) {
    const findings = [];
    const summary = {
      aiSandboxAudited: true,
      totalSandboxViolations: 0,
      customOpLoadViolations: 0,
      hostMemoryEscapeViolations: 0,
      unrestrictedSyscallViolations: 0,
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
      const fnEndLine = fn.endLine || (fnStartLine + 100);
      const isAiKernelContext = AI_KERNEL_FUNC_PATTERNS.test(fnName) || /tensor|operator|model|infer/i.test(fnName);

      // Check function lines for guards
      let fnHasSignatureGuards = false;
      let fnHasSandboxGuards = false;
      let fnHasSyscallGuards = false;
      for (let l = Math.max(0, fnStartLine - 1); l < Math.min(lines.length, fnEndLine); l++) {
        if (SIGNATURE_VERIFY_PATTERNS.test(lines[l])) fnHasSignatureGuards = true;
        if (SANDBOX_BOUND_PATTERNS.test(lines[l])) fnHasSandboxGuards = true;
        if (SYSCALL_SANDBOX_PATTERNS.test(lines[l])) fnHasSyscallGuards = true;
      }

      // 1. Audit Custom Op / Plugin Dynamic Loading without Signature Verification
      walkTree(fn, (node) => {
        if (node.type === 'CallExpression') {
          const calleeName = node.callee?.name || exprToString(node.callee);
          if (DYNAMIC_LOAD_FUNCS.test(calleeName)) {
            const nodeLine = node.line || fnStartLine;

            let hasSignatureVerification = fnHasSignatureGuards;
            for (let i = Math.max(0, nodeLine - 8); i < Math.min(lines.length, nodeLine + 5); i++) {
              if (lines[i] && SIGNATURE_VERIFY_PATTERNS.test(lines[i])) {
                hasSignatureVerification = true;
                break;
              }
            }

            if (!hasSignatureVerification) {
              summary.customOpLoadViolations++;
              findings.push({
                ruleId: 'C-SEC-039',
                title: 'Unsanitized AI Execution Runtime Sandbox Escape',
                findingType: AiSandboxFindingType.AI_UNSANDBOXED_CUSTOM_OP_LOAD,
                severity: 'CRITICAL',
                cwe: 'CWE-862',
                owasp: 'A05:2026 - Security Misconfiguration',
                cvss: {
                  score: 9.3,
                  severity: 'CRITICAL',
                  vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H',
                },
                file: filePath,
                line: nodeLine,
                function: fnName,
                message: `Dynamic loading of custom operator library via '${calleeName}' lacks cryptographic signature verification and whitelist validation. Adversarial model weights can inject and execute arbitrary shared objects in the host runtime context.`,
              });
            }
          }
        }
      });

      // 2. Audit Unsandboxed Host Pointer Dereference in AI Kernel Context
      if (isAiKernelContext) {
        walkTree(fn, (node) => {
          // Check memcpy/memmove to tensor->data or host pointers
          if (node.type === 'CallExpression') {
            const calleeName = node.callee?.name || exprToString(node.callee);
            if (calleeName === 'memcpy' || calleeName === 'memmove') {
              const rawArgs = node.args || node.arguments || [];
              const destArg = exprToString(rawArgs[0]);
              if (HOST_PTR_PATTERNS.test(destArg) && !fnHasSandboxGuards) {
                const nodeLine = node.line || fnStartLine;
                summary.hostMemoryEscapeViolations++;
                findings.push({
                  ruleId: 'C-SEC-039',
                  title: 'Unsanitized AI Execution Runtime Sandbox Escape',
                  findingType: AiSandboxFindingType.AI_RUNTIME_HOST_MEMORY_ESCAPE,
                  severity: 'CRITICAL',
                  cwe: 'CWE-119',
                  owasp: 'A05:2026 - Security Misconfiguration',
                  cvss: {
                    score: 9.1,
                    severity: 'CRITICAL',
                    vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H',
                  },
                  file: filePath,
                  line: nodeLine,
                  function: fnName,
                  message: `AI kernel '${fnName}' writes to host memory pointer '${destArg}' without verifying sandbox arena boundaries (sandbox_base <= ptr && ptr + size <= sandbox_limit). An adversarial computation graph can corrupt host address space.`,
                });
              }
            }
          }

          // Check direct dereference assignment: *host_ptr = val or tensor->data[i] = val
          if (node.type === 'AssignmentExpression') {
            const leftStr = exprToString(node.left);
            if ((HOST_PTR_PATTERNS.test(leftStr) || leftStr.startsWith('*')) && !fnHasSandboxGuards) {
              const nodeLine = node.line || fnStartLine;
              if (HOST_PTR_PATTERNS.test(leftStr)) {
                const existing = findings.find((f) => f.line === nodeLine && f.ruleId === 'C-SEC-039');
                if (!existing) {
                  summary.hostMemoryEscapeViolations++;
                  findings.push({
                    ruleId: 'C-SEC-039',
                    title: 'Unsanitized AI Execution Runtime Sandbox Escape',
                    findingType: AiSandboxFindingType.AI_RUNTIME_HOST_MEMORY_ESCAPE,
                    severity: 'CRITICAL',
                    cwe: 'CWE-119',
                    owasp: 'A05:2026 - Security Misconfiguration',
                    cvss: {
                      score: 9.1,
                      severity: 'CRITICAL',
                      vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H',
                    },
                    file: filePath,
                    line: nodeLine,
                    function: fnName,
                    message: `Direct uncontained store to host tensor memory '${leftStr}' without runtime sandbox clipping or arena boundary checks.`,
                  });
                }
              }
            }
          }

          // 3. Audit Unrestricted Syscalls within AI Kernel Context
          if (node.type === 'CallExpression') {
            const calleeName = node.callee?.name || exprToString(node.callee);
            if (DANGEROUS_SYSCALL_FUNCS.test(calleeName)) {
              const nodeLine = node.line || fnStartLine;
              let hasSyscallSandbox = fnHasSyscallGuards;
              for (let i = Math.max(0, nodeLine - 8); i < Math.min(lines.length, nodeLine + 5); i++) {
                if (lines[i] && SYSCALL_SANDBOX_PATTERNS.test(lines[i])) {
                  hasSyscallSandbox = true;
                  break;
                }
              }

              if (!hasSyscallSandbox) {
                summary.unrestrictedSyscallViolations++;
                findings.push({
                  ruleId: 'C-SEC-039',
                  title: 'Unsanitized AI Execution Runtime Sandbox Escape',
                  findingType: AiSandboxFindingType.AI_UNRESTRICTED_KERNEL_SYSCALL_ESCAPE,
                  severity: 'CRITICAL',
                  cwe: 'CWE-668',
                  owasp: 'A01:2026 - Broken Access Control',
                  cvss: {
                    score: 9.6,
                    severity: 'CRITICAL',
                    vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H',
                  },
                  file: filePath,
                  line: nodeLine,
                  function: fnName,
                  message: `Custom AI operator executes unrestricted system call '${calleeName}' within inference graph without seccomp or capability isolation, enabling arbitrary host command execution from adversarial models.`,
                });
              }
            }
          }
        });
      }
    }

    summary.totalSandboxViolations = findings.length;
    return { findings, summary };
  }
}
