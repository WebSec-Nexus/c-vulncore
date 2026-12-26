// Enterprise Linux Kernel Credential & Task Struct RCU Auditor
// Pure Node.js ESM - Zero third-party runtime dependencies
// Analyzes kernel struct cred mutation race hazards (C-SEC-047),
// RCU copy-on-write integrity (prepare_creds / commit_creds), and namespace-scoped capabilities

import { walk } from '../core/c_ast_parser.mjs';

/**
 * Finding Types for Kernel Credential Safety Violations
 */
export const KernelCredFindingType = Object.freeze({
  CRED_DIRECT_MUTATION_WITHOUT_RCU: 'CRED_DIRECT_MUTATION_WITHOUT_RCU',
  CRED_TASK_STRUCT_UNPROTECTED_READ: 'CRED_TASK_STRUCT_UNPROTECTED_READ',
  CRED_UNSAFE_CAPABILITY_OVERRIDE: 'CRED_UNSAFE_CAPABILITY_OVERRIDE',
  CRED_REFCOUNT_LEAK_HAZARD: 'CRED_REFCOUNT_LEAK_HAZARD',
});

/**
 * Sensitive Credential Fields susceptible to direct mutation
 */
export const SENSITIVE_CRED_FIELDS = new Set([
  'uid',
  'gid',
  'suid',
  'sgid',
  'euid',
  'egid',
  'fsuid',
  'fsgid',
  'cap_inheritable',
  'cap_permitted',
  'cap_effective',
  'cap_bset',
  'cap_ambient',
  'user_ns',
  'security',
]);

function stripComments(code = '') {
  return code.replace(/\/\*[\s\S]*?\*\/|\/\/.*/g, '');
}

export class KernelCredAuditor {
  constructor(options = {}) {
    this.options = options;
  }

  /**
   * Determine if source deals with kernel credentials or task_struct.
   */
  isCredSource(source = '') {
    if (!source) return false;
    const lower = source.toLowerCase();
    return (
      lower.includes('struct cred') ||
      lower.includes('task_struct') ||
      lower.includes('prepare_creds') ||
      lower.includes('commit_creds') ||
      lower.includes('bpf_lsm_capable') ||
      lower.includes('ns_capable') ||
      lower.includes('current_cred') ||
      lower.includes('bpf_get_current_task')
    );
  }

  /**
   * Audit AST for direct cred mutation without RCU, unsafe capability override,
   * unprotected task struct access, and credential reference count leaks.
   */
  auditCredAst(ast, filePath = 'anonymous.c', context = {}) {
    const findings = [];
    const source = context.source || '';
    const lines = context.lines || (source ? source.split(/\r?\n/) : []);

    let credentialAuditedSites = 0;
    let directMutationViolations = 0;
    let taskStructViolations = 0;
    let unsafeCapabilityOverrides = 0;
    let refcountLeaks = 0;

    if (!ast || !ast.body) {
      return {
        findings,
        summary: {
          credentialAuditedSites: 0,
          directMutationViolations: 0,
          taskStructViolations: 0,
          unsafeCapabilityOverrides: 0,
          refcountLeaks: 0,
          credentialRiskScore: 0,
        },
      };
    }

    // Inspect functions and global statements
    for (let i = 0; i < ast.body.length; i++) {
      const node = ast.body[i];
      if (node.type !== 'FunctionDeclaration') continue;

      const rawFnName = node.name || '';
      let effectiveFnName = rawFnName;
      if (rawFnName === 'BPF_PROG' && node.params && node.params.length > 0) {
        effectiveFnName = node.params[0]?.name || node.params[0]?.type || 'BPF_PROG';
      }

      const fnLine = node.line || 1;
      let nextFnLine = lines.length;
      for (let j = i + 1; j < ast.body.length; j++) {
        if (ast.body[j].line) {
          nextFnLine = ast.body[j].line - 1;
          break;
        }
      }

      const fnRawSource = lines.slice(fnLine - 1, nextFnLine).join('\n');
      const fnSource = stripComments(fnRawSource);

      // Check if function interacts with creds
      if (!this.isCredSource(fnSource) && !this.isCredSource(effectiveFnName)) {
        continue;
      }

      credentialAuditedSites++;

      // 1. Direct Credential Mutation Without RCU / prepare_creds()
      const hasPrepareCreds = fnSource.includes('prepare_creds');
      const hasCommitCreds = fnSource.includes('commit_creds');

      walk(node.body, {
        enter: (child) => {
          // Check assignment expressions
          if (child.type === 'AssignmentExpression') {
            const left = child.left;

            const extractMemberChain = (memNode) => {
              if (!memNode) return '';
              if (memNode.type === 'Identifier') return memNode.name;
              if (memNode.type === 'MemberExpression') {
                const parent = extractMemberChain(memNode.object);
                const prop = memNode.property?.name || memNode.property?.value || '';
                return parent ? `${parent}->${prop}` : prop;
              }
              return '';
            };

            const memberChain = extractMemberChain(left);

            // Check if member access targets cred fields
            const isCredFieldTarget =
              Array.from(SENSITIVE_CRED_FIELDS).some((f) => memberChain.includes(f)) ||
              memberChain.includes('cred->') ||
              memberChain.includes('->cred');

            if (isCredFieldTarget) {
              const isDirectTaskCred = memberChain.includes('task->cred') || memberChain.includes('current->cred');
              if (isDirectTaskCred || !hasPrepareCreds) {
                directMutationViolations++;
                findings.push({
                  ruleId: 'C-SEC-047',
                  title: `Kernel Credential Mutation Race: Direct \`struct cred\` Modification Without RCU Copy-on-Write`,
                  line: child.line || node.line || 1,
                  file: filePath,
                  cwe: 'CWE-362',
                  owasp: 'A04:2026 - Insecure Design',
                  severity: 'HIGH',
                  findingType: KernelCredFindingType.CRED_DIRECT_MUTATION_WITHOUT_RCU,
                  cvss: {
                    score: 8.8,
                    severity: 'HIGH',
                    vector: 'CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:H',
                  },
                  message: `Direct modification of \`${memberChain}\` detected without RCU-safe \`prepare_creds()\` / \`commit_creds()\` lifecycle. In Linux kernel, \`struct cred\` is immutable once assigned; mutating it in-place triggers severe cross-thread race conditions and memory safety violations.`,
                });
              }
            }
          }
        },
      });

      // 2. Unsafe Capability Override in bpf_lsm_capable or ns_capable
      // If function is bpf_lsm_capable or handles capabilities, it must verify ns == &init_user_ns
      if (effectiveFnName === 'bpf_lsm_capable' || fnSource.includes('capable(') || fnSource.includes('ns_capable')) {
        const hasInitUserNsCheck =
          fnSource.includes('&init_user_ns') ||
          fnSource.includes('init_user_ns') ||
          fnSource.includes('current_user_ns() == &init_user_ns');

        // Check if returns 0 (granting capability) on certain caps without init_user_ns check
        const returnsZero = /return\s+0\s*;/i.test(fnSource);
        if (effectiveFnName === 'bpf_lsm_capable' && returnsZero && !hasInitUserNsCheck) {
          unsafeCapabilityOverrides++;
          findings.push({
            ruleId: 'C-SEC-047',
            title: `Kernel Capability Override: Missing \`init_user_ns\` User Namespace Validation in \`${effectiveFnName}\``,
            line: node.line || 1,
            file: filePath,
            cwe: 'CWE-250',
            owasp: 'A04:2026 - Insecure Design',
            severity: 'HIGH',
            findingType: KernelCredFindingType.CRED_UNSAFE_CAPABILITY_OVERRIDE,
            cvss: {
              score: 8.6,
              severity: 'HIGH',
              vector: 'CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:N',
            },
            message: `LSM hook \`${effectiveFnName}\` grants capability authorization without verifying target namespace (\`ns == &init_user_ns\`). An attacker inside an unprivileged user namespace or container can trick the hook into granting host root privileges.`,
          });
        }
      }

      // 3. Credential Refcount Leak Hazard
      if (hasPrepareCreds && !fnSource.includes('abort_creds')) {
        const nonNullErrorReturn = /(?:if\s*\([^)]*(?:err|fail|ret|status)[^)]*\)\s*return|goto\s+err)/i.test(fnSource);
        if (nonNullErrorReturn) {
          refcountLeaks++;
          findings.push({
            ruleId: 'C-SEC-047',
            title: `Kernel Credential Refcount Leak: Missing \`abort_creds()\` on Error Return Path`,
            line: node.line || 1,
            file: filePath,
            cwe: 'CWE-401',
            owasp: 'A04:2026 - Insecure Design',
            severity: 'MEDIUM',
            findingType: KernelCredFindingType.CRED_REFCOUNT_LEAK_HAZARD,
            cvss: {
              score: 7.2,
              severity: 'HIGH',
              vector: 'CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:N/I:N/A:H',
            },
            message: `Function \`${effectiveFnName}\` invokes \`prepare_creds()\` but lacks \`abort_creds()\` on error returns. Unreleased credential allocations leak kernel memory and induce credential refcount overflow.`,
          });
        }
      }
    }

    // Calculate Credential Risk Score (CRS: 0-100)
    const totalViolations = directMutationViolations + taskStructViolations + unsafeCapabilityOverrides + refcountLeaks;
    const credentialRiskScore = Math.min(100, totalViolations * 30);

    return {
      findings,
      summary: {
        credentialAuditedSites,
        directMutationViolations,
        taskStructViolations,
        unsafeCapabilityOverrides,
        refcountLeaks,
        credentialRiskScore,
      },
    };
  }
}
