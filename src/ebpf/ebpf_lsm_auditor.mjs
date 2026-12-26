// Enterprise Linux Kernel eBPF LSM Security Boundary & Kernel Hook Verifier
// Pure Node.js ESM - Zero third-party runtime dependencies
// Analyzes bpf_lsm_* hooks, sleepable execution context (SEC("lsm.s/...")),
// return code sanitization (-EPERM vs positive errno), and path traversal integrity

import { walk } from '../core/c_ast_parser.mjs';

/**
 * Standard Linux Security Module (LSM) BPF Hook Names
 */
export const STANDARD_LSM_HOOKS = new Set([
  'bpf_lsm_file_open',
  'bpf_lsm_file_permission',
  'bpf_lsm_file_alloc_security',
  'bpf_lsm_path_chmod',
  'bpf_lsm_path_chown',
  'bpf_lsm_path_unlink',
  'bpf_lsm_path_mkdir',
  'bpf_lsm_path_rmdir',
  'bpf_lsm_path_rename',
  'bpf_lsm_path_link',
  'bpf_lsm_path_symlink',
  'bpf_lsm_bprm_check_security',
  'bpf_lsm_bprm_creds_for_exec',
  'bpf_lsm_task_alloc',
  'bpf_lsm_task_free',
  'bpf_lsm_task_fix_setuid',
  'bpf_lsm_socket_connect',
  'bpf_lsm_socket_bind',
  'bpf_lsm_socket_listen',
  'bpf_lsm_socket_accept',
  'bpf_lsm_socket_sendmsg',
  'bpf_lsm_socket_recvmsg',
  'bpf_lsm_inode_permission',
  'bpf_lsm_inode_create',
  'bpf_lsm_inode_unlink',
  'bpf_lsm_capable',
  'bpf_lsm_ptrace_access_check',
  'bpf_lsm_ptrace_traceme',
]);

/**
 * Sleepable Linux Kernel BPF Helper Functions
 * Can ONLY be invoked inside sleepable BPF programs (e.g. SEC("lsm.s/..."))
 */
export const SLEEPABLE_BPF_HELPERS = new Set([
  'bpf_d_path',
  'bpf_copy_from_user',
  'bpf_copy_from_user_task',
  'bpf_ima_inode_hash',
  'bpf_task_storage_get',
  'bpf_sk_storage_get',
]);

/**
 * Finding Types for eBPF LSM Security Boundary Violations
 */
export const EbpfLsmFindingType = Object.freeze({
  LSM_UNSANITIZED_RETURN_CODE: 'LSM_UNSANITIZED_RETURN_CODE',
  LSM_UNCHECKED_PATH_TRAVERSAL: 'LSM_UNCHECKED_PATH_TRAVERSAL',
  LSM_SLEEPABLE_CONTEXT_VIOLATION: 'LSM_SLEEPABLE_CONTEXT_VIOLATION',
  LSM_TOCTOU_FILE_INSPECTION: 'LSM_TOCTOU_FILE_INSPECTION',
});

export class EbpfLsmAuditor {
  constructor(options = {}) {
    this.options = options;
  }

  /**
   * Determine if a C/C++ source code represents an eBPF LSM hook.
   */
  isLsmSource(source = '', ast = null) {
    if (!source && !ast) return false;
    const lower = source.toLowerCase();
    if (lower.includes('sec("lsm') || lower.includes("sec('lsm") || lower.includes('bpf_lsm_')) {
      return true;
    }
    if (lower.includes('bpf_prog(') && (lower.includes('lsm') || lower.includes('file_open') || lower.includes('bprm_check'))) {
      return true;
    }
    return false;
  }

  /**
   * Audit AST for eBPF LSM hook security bypasses, un-sanitized return codes,
   * non-sleepable helper usage, and path traversal inspection flaws.
   */
  auditLsmAst(ast, filePath = 'anonymous.c', context = {}) {
    const findings = [];
    const source = context.source || '';
    const lines = context.lines || (source ? source.split(/\r?\n/) : []);

    let lsmHooksAudited = 0;
    let returnCodeViolations = 0;
    let pathTraversalViolations = 0;
    let sleepableContextViolations = 0;
    let toctouViolations = 0;

    if (!ast || !ast.body) {
      return {
        findings,
        summary: {
          lsmHooksAudited: 0,
          returnCodeViolations: 0,
          pathTraversalViolations: 0,
          sleepableContextViolations: 0,
          toctouViolations: 0,
          lsmSecurityScore: 100,
        },
      };
    }

    // Inspect functions
    for (const node of ast.body) {
      if (node.type !== 'FunctionDeclaration') continue;

      const rawFnName = node.name || '';
      let effectiveFnName = rawFnName;
      if (rawFnName === 'BPF_PROG' && node.params && node.params.length > 0) {
        effectiveFnName = node.params[0]?.name || node.params[0]?.type || 'BPF_PROG';
      }

      // Determine hook association
      const lineNum = node.line || 1;
      const precedingLines = lines.slice(Math.max(0, lineNum - 6), lineNum).join('\n');
      const isLsmSection = precedingLines.includes('SEC("lsm') || precedingLines.includes("SEC('lsm");
      const isSleepable = precedingLines.includes('SEC("lsm.s') || precedingLines.includes("SEC('lsm.s");
      const isStandardLsmHook = STANDARD_LSM_HOOKS.has(effectiveFnName) || effectiveFnName.startsWith('bpf_lsm_');

      if (!isLsmSection && !isStandardLsmHook) {
        // Not an LSM hook
        continue;
      }

      lsmHooksAudited++;

      // Analyze function body
      const fnSource = node.body ? lines.slice(lineNum - 1, Math.min(lines.length, lineNum + 80)).join('\n') : '';

      // 1. Sleepable Context Violation
      // If the hook is NOT sleepable (SEC("lsm/...")) but invokes sleepable helpers like bpf_d_path
      if (!isSleepable) {
        walk(node.body, {
          enter: (child) => {
            if (child.type === 'CallExpression' && child.callee?.name) {
              const callee = child.callee.name;
              if (SLEEPABLE_BPF_HELPERS.has(callee)) {
                sleepableContextViolations++;
                findings.push({
                  ruleId: 'C-SEC-046',
                  title: `eBPF LSM Non-Sleepable Context Violation: Sleepable Helper \`${callee}\` in Non-Sleepable Hook`,
                  line: child.line || node.line || 1,
                  file: filePath,
                  cwe: 'CWE-670',
                  owasp: 'A01:2026 - Broken Access Control',
                  severity: 'HIGH',
                  findingType: EbpfLsmFindingType.LSM_SLEEPABLE_CONTEXT_VIOLATION,
                  helper: callee,
                  cvss: {
                    score: 8.2,
                    severity: 'HIGH',
                    vector: 'CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:C/C:H/I:N/A:H',
                  },
                  message: `Sleepable BPF helper \`${callee}\` invoked in non-sleepable LSM hook \`${effectiveFnName}\`. Linux kernel requires SEC("lsm.s/...") to permit sleepable helpers without verifier panic or deadlock.`,
                });
              }
            }
          },
        });
      }

      // 2. Unchecked Path Traversal & Leaf Component Spoofing
      // Detecting access to dentry->d_name.name without resolving full path via bpf_d_path
      let hasBpfDPathCall = false;
      let dPathChecked = false;
      let hasLeafDentryAccess = false;
      let leafDentryLine = node.line || 1;

      walk(node.body, {
        enter: (child) => {
          if (child.type === 'CallExpression' && child.callee?.name === 'bpf_d_path') {
            hasBpfDPathCall = true;
          }
          if (child.type === 'MemberExpression') {
            const propName = child.property?.name || child.property?.value || '';
            const objName = child.object?.name || child.object?.property?.name || '';
            if (propName === 'd_name' || (objName === 'd_name' && propName === 'name')) {
              hasLeafDentryAccess = true;
              leafDentryLine = child.line || leafDentryLine;
            }
          }
        },
      });

      // Also check source text for leaf dentry pattern
      if (/dentry->d_name\.name|f_path\.dentry->d_name\.name/i.test(fnSource)) {
        hasLeafDentryAccess = true;
      }

      if (hasLeafDentryAccess && !hasBpfDPathCall) {
        pathTraversalViolations++;
        findings.push({
          ruleId: 'C-SEC-046',
          title: `eBPF LSM Unchecked Path Traversal: Leaf Dentry Inspection Bypass in \`${effectiveFnName}\``,
          line: leafDentryLine,
          file: filePath,
          cwe: 'CWE-862',
          owasp: 'A01:2026 - Broken Access Control',
          severity: 'HIGH',
          findingType: EbpfLsmFindingType.LSM_UNCHECKED_PATH_TRAVERSAL,
          cvss: {
            score: 8.7,
            severity: 'HIGH',
            vector: 'CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:N',
          },
          message: `LSM hook \`${effectiveFnName}\` inspects leaf dentry name (\`dentry->d_name.name\`) without resolving canonical mount path via \`bpf_d_path()\`. An adversary can bypass access restrictions via hardlinks or duplicate filenames across directories.`,
        });
      }

      // Check if bpf_d_path return value is checked (ret < 0)
      if (hasBpfDPathCall) {
        const hasDPathErrorCheck =
          /bpf_d_path\s*\([^)]*\)\s*<\s*0/i.test(fnSource) ||
          /(?:ret|err|res)\s*=\s*bpf_d_path/i.test(fnSource) && /(?:ret|err|res)\s*<\s*0/i.test(fnSource);
        if (!hasDPathErrorCheck) {
          pathTraversalViolations++;
          findings.push({
            ruleId: 'C-SEC-046',
            title: `eBPF LSM Unchecked Helper Return Code: Ignored \`bpf_d_path()\` Status in \`${effectiveFnName}\``,
            line: node.line || 1,
            file: filePath,
            cwe: 'CWE-285',
            owasp: 'A01:2026 - Broken Access Control',
            severity: 'HIGH',
            findingType: EbpfLsmFindingType.LSM_UNCHECKED_PATH_TRAVERSAL,
            cvss: {
              score: 8.5,
              severity: 'HIGH',
              vector: 'CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:N',
            },
            message: `LSM hook \`${effectiveFnName}\` calls \`bpf_d_path()\` without verifying negative return code (\`ret < 0\`). On buffer truncation or path resolution failure, inspection proceeds on unvalidated buffer content.`,
          });
        }
      }

      // 3. Unsanitized Return Code / Positive Errno Violation
      // Linux LSM convention: 0 = Allow, negative errno (-EPERM, -EACCES) = Deny.
      // Returning positive integer (e.g. return EPERM; return 1;) is treated as ALLOW by the kernel!
      walk(node.body, {
        enter: (child) => {
          if (child.type === 'ReturnStatement') {
            const retArg = child.argument;
            if (!retArg) return;

            // Check if returning literal positive number or identifier without minus sign
            let isPositiveLiteral = false;
            let isPositiveErrnoIdent = false;
            let returnedValStr = '';

            if (retArg.type === 'NumericLiteral' && typeof retArg.value === 'number') {
              returnedValStr = String(retArg.value);
              if (retArg.value > 0) {
                isPositiveLiteral = true;
              }
            } else if (retArg.type === 'Identifier') {
              returnedValStr = retArg.name;
              // Check if it's an errno constant without unary minus
              if (/^(?:EPERM|EACCES|ENOENT|EINVAL|EFAULT|ENOMEM|EEXIST)$/i.test(retArg.name)) {
                isPositiveErrnoIdent = true;
              }
            }

            if (isPositiveLiteral || isPositiveErrnoIdent) {
              returnCodeViolations++;
              findings.push({
                ruleId: 'C-SEC-046',
                title: `eBPF LSM Unsanitized Return Code: Positive Error Code \`${returnedValStr}\` Allows Operation`,
                line: child.line || node.line || 1,
                file: filePath,
                cwe: 'CWE-670',
                owasp: 'A01:2026 - Broken Access Control',
                severity: 'HIGH',
                findingType: EbpfLsmFindingType.LSM_UNSANITIZED_RETURN_CODE,
                returnedValue: returnedValStr,
                cvss: {
                  score: 8.7,
                  severity: 'HIGH',
                  vector: 'CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:N',
                },
                message: `LSM hook \`${effectiveFnName}\` returns positive value \`${returnedValStr}\` instead of negative errno (\`-${returnedValStr}\`). In Linux LSM semantics, positive return values are interpreted as permission granted, causing a silent security bypass.`,
              });
            }
          }
        },
      });

      // 4. TOCTOU File Inspection in LSM Hook
      // Reading file paths using userspace read helpers instead of kernel structures
      walk(node.body, {
        enter: (child) => {
          if (child.type === 'CallExpression' && child.callee?.name) {
            const callee = child.callee.name;
            if (callee === 'bpf_probe_read_user_str' || callee === 'bpf_probe_read_user') {
              toctouViolations++;
              findings.push({
                ruleId: 'C-SEC-046',
                title: `eBPF LSM TOCTOU Inspection: Userspace Memory Read in Kernel LSM Hook \`${effectiveFnName}\``,
                line: child.line || node.line || 1,
                file: filePath,
                cwe: 'CWE-367',
                owasp: 'A01:2026 - Broken Access Control',
                severity: 'MEDIUM',
                findingType: EbpfLsmFindingType.LSM_TOCTOU_FILE_INSPECTION,
                cvss: {
                  score: 7.1,
                  severity: 'HIGH',
                  vector: 'CVSS:3.1/AV:L/AC:H/PR:L/UI:N/S:U/C:H/I:H/A:N',
                },
                message: `LSM hook \`${effectiveFnName}\` inspects userspace path string via \`${callee}\`. Userspace memory is mutable and introduces Time-Of-Check to Time-Of-Use (TOCTOU) race conditions. Validate kernel dentry/file objects directly.`,
              });
            }
          }
        },
      });
    }

    // Calculate LSM Security Score (LSS: 0-100)
    const totalViolations = returnCodeViolations + pathTraversalViolations + sleepableContextViolations + toctouViolations;
    const lsmSecurityScore = Math.max(0, 100 - totalViolations * 25);

    return {
      findings,
      summary: {
        lsmHooksAudited,
        returnCodeViolations,
        pathTraversalViolations,
        sleepableContextViolations,
        toctouViolations,
        lsmSecurityScore,
      },
    };
  }
}
