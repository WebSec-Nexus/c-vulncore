// ARMv8.5-A Memory Tagging Extension (MTE) Hardware Safety Auditor
// Zero external runtime dependencies - pure Node.js ESM

import { walk } from '../core/c_ast_parser.mjs';

export const MteFindingType = {
  UNTAGGED_DEREFERENCE: 'MTE_UNTAGGED_DEREFERENCE',
  MISSING_SET_TAG: 'MTE_MISSING_SET_TAG',
  GRANULE_MISALIGNMENT: 'MTE_GRANULE_MISALIGNMENT',
  MISSING_PRCTL_ENABLE: 'MTE_MISSING_PRCTL_ENABLE',
  TAG_STRIPPING: 'MTE_TAG_STRIPPING',
  STALE_TAG_DEREF: 'MTE_STALE_TAG_DEREF',
};

function getCalleeName(calleeNode) {
  if (!calleeNode) return '';
  if (calleeNode.type === 'Identifier') return calleeNode.name;
  if (calleeNode.type === 'CastExpression') return getCalleeName(calleeNode.expression);
  return '';
}

function getArgs(callNode) {
  return callNode.args || callNode.arguments || [];
}

export class MteAuditor {
  constructor(options = {}) {
    this.options = options;
  }

  isMteContext(source, ast) {
    if (!source) return false;
    return (
      source.includes('__arm_mte') ||
      source.includes('PROT_MTE') ||
      source.includes('PR_SET_TAGGED_ADDR_CTRL') ||
      source.includes('PR_MTE_') ||
      source.includes('arm_mte.h') ||
      source.includes('mte_alloc') ||
      source.includes('mte_set_tag')
    );
  }

  auditMteAst(ast, filePath = 'anonymous.c', context = {}) {
    const findings = [];
    const source = context.source || (ast && ast.source) || '';
    if (!this.isMteContext(source, ast)) {
      return { findings, summary: { checkedFiles: 1, mteActive: false } };
    }

    let hasPrctlEnable = false;
    let hasMainFunction = false;
    let hasMteAllocOrIntrinsic = false;

    // Scan whole file: check for PR_SET_TAGGED_ADDR_CTRL enablement in main/global
    walk(ast, {
      enter(node) {
        if (node.type === 'FunctionDeclaration') {
          if (node.name === 'main') hasMainFunction = true;
        }
        if (node.type === 'CallExpression') {
          const fnName = getCalleeName(node.callee);
          if (fnName === 'prctl') {
            const args = getArgs(node);
            const firstArg = args[0];
            const firstArgStr = firstArg?.name || firstArg?.value || '';
            if (String(firstArgStr).includes('PR_SET_TAGGED_ADDR_CTRL')) {
              hasPrctlEnable = true;
            }
          }
          if (
            fnName.startsWith('__arm_mte') ||
            fnName === 'mte_alloc' ||
            fnName.includes('mte')
          ) {
            hasMteAllocOrIntrinsic = true;
          }
          if (fnName === 'mmap') {
            const args = getArgs(node);
            const protArg = args[2];
            if (protArg && String(protArg.name || protArg.value || '').includes('PROT_MTE')) {
              hasMteAllocOrIntrinsic = true;
            }
          }
        }
      },
    });

    if (hasMainFunction && hasMteAllocOrIntrinsic && !hasPrctlEnable) {
      findings.push({
        ruleId: 'C-SEC-021',
        title: 'MTE Configuration Missing: Process Tagged Address Control Not Enabled',
        line: 1,
        file: filePath,
        message:
          'ARMv8.5-A MTE intrinsics or PROT_MTE used without calling prctl(PR_SET_TAGGED_ADDR_CTRL, PR_TAGGED_ADDR_ENABLE | ...). Without kernel enablement, hardware tag faults are suppressed or ignored.',
        cwe: 'CWE-119',
        owasp: 'A08:2026 - Software and Data Integrity Failures',
        mteViolationType: MteFindingType.MISSING_PRCTL_ENABLE,
        cvss: {
          score: 7.5,
          severity: 'HIGH',
          vector: 'CVSS:3.1/AV:L/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:H',
        },
      });
    }

    // Function-level lifecycle tracking
    walk(ast, {
      enter: (node) => {
        if (node.type === 'FunctionDeclaration' && node.body) {
          this.analyzeFunction(node, filePath, findings, source);
        }
      },
    });

    return {
      findings,
      summary: {
        checkedFiles: 1,
        mteActive: true,
        violationsCount: findings.length,
      },
    };
  }

  analyzeFunction(fnNode, filePath, findings, source) {
    const ptrMap = new Map();
    const retaggedMap = new Map();

    walk(fnNode.body, {
      enter: (node) => {
        // Track variable allocations
        if (node.type === 'VariableDeclaration') {
          for (const decl of node.declarators || []) {
            const varName = decl.name;
            const init = decl.init;
            let callExpr = null;

            if (init && init.type === 'CallExpression') callExpr = init;
            else if (init && init.type === 'CastExpression' && init.expression?.type === 'CallExpression') {
              callExpr = init.expression;
            }

            if (callExpr) {
              const callee = getCalleeName(callExpr.callee);
              if (callee === 'malloc' || callee === 'calloc') {
                ptrMap.set(varName, {
                  state: 'RAW_UNALIGNED',
                  line: node.line || callExpr.line,
                  name: varName,
                });
              } else if (callee === 'aligned_alloc' || callee === 'posix_memalign' || callee === 'mmap') {
                ptrMap.set(varName, {
                  state: 'ALIGNED_16',
                  line: node.line || callExpr.line,
                  name: varName,
                });
              }
            }
          }
        }

        // Track __arm_mte_create_random_tag
        if (node.type === 'VariableDeclaration' || node.type === 'AssignmentExpression') {
          let targetVar = null;
          let callNode = null;

          if (node.type === 'VariableDeclaration') {
            for (const decl of node.declarators || []) {
              targetVar = decl.name;
              let init = decl.init;
              if (init && init.type === 'CastExpression') init = init.expression;
              if (init && init.type === 'CallExpression') callNode = init;
            }
          } else if (node.type === 'AssignmentExpression') {
            targetVar = node.left?.name;
            let rhs = node.right;
            if (rhs && rhs.type === 'CastExpression') rhs = rhs.expression;
            if (rhs && rhs.type === 'CallExpression') callNode = rhs;
          }

          if (targetVar && callNode) {
            const callee = getCalleeName(callNode.callee);
            if (callee === '__arm_mte_create_random_tag') {
              const args = getArgs(callNode);
              const baseArg = args[0];
              const baseName = baseArg?.name;

              // Check granule alignment
              const baseInfo = ptrMap.get(baseName);
              if (baseInfo && baseInfo.state === 'RAW_UNALIGNED') {
                findings.push({
                  ruleId: 'C-SEC-021',
                  title: 'MTE Granule Misalignment: Non-16-Byte Aligned Allocation Tagged',
                  line: callNode.line || node.line || 1,
                  file: filePath,
                  message: `Pointer '${baseName}' allocated via malloc() without 16-byte alignment passed to __arm_mte_create_random_tag(). ARMv8.5-A MTE requires 16-byte granule alignment; use aligned_alloc(16, size).`,
                  cwe: 'CWE-119',
                  owasp: 'A08:2026 - Software and Data Integrity Failures',
                  mteViolationType: MteFindingType.GRANULE_MISALIGNMENT,
                  cvss: {
                    score: 7.8,
                    severity: 'HIGH',
                    vector: 'CVSS:3.1/AV:L/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H',
                  },
                });
              }

              ptrMap.set(targetVar, {
                state: 'TAG_GENERATED',
                baseName,
                line: callNode.line || node.line || 1,
                committed: false,
              });

              if (baseName && baseName !== targetVar) {
                retaggedMap.set(baseName, {
                  retaggedTo: targetVar,
                  line: callNode.line || node.line || 1,
                });
              }
            }
          }
        }

        // Track __arm_mte_set_tag
        if (node.type === 'CallExpression') {
          const callee = getCalleeName(node.callee);
          if (callee === '__arm_mte_set_tag') {
            const args = getArgs(node);
            const arg = args[0];
            const argName = arg?.name;
            if (argName && ptrMap.has(argName)) {
              const info = ptrMap.get(argName);
              info.state = 'TAG_COMMITTED';
              info.committed = true;
            }
          }
        }

        // Track pointer tag stripping: (tagged_ptr & 0x00FFFFFFFFFFFFFF)
        if (node.type === 'VariableDeclaration' || node.type === 'AssignmentExpression') {
          let varName = null;
          let expr = null;

          if (node.type === 'VariableDeclaration') {
            for (const decl of node.declarators || []) {
              varName = decl.name;
              expr = decl.init;
            }
          } else if (node.type === 'AssignmentExpression') {
            varName = node.left?.name;
            expr = node.right;
          }

          if (expr && expr.type === 'CastExpression') expr = expr.expression;
          if (expr && expr.type === 'BinaryExpression' && expr.operator === '&') {
            let leftArg = expr.left;
            if (leftArg && leftArg.type === 'CastExpression') leftArg = leftArg.expression;
            const leftName = leftArg?.name;
            const rightRaw = String(expr.right?.raw || expr.right?.value || '');

            if (
              leftName &&
              ptrMap.has(leftName) &&
              (rightRaw.toLowerCase().includes('ffffff') || rightRaw.includes('0x00'))
            ) {
              findings.push({
                ruleId: 'C-SEC-021',
                title: 'MTE Tag Stripping: Pointer Masking Strips Hardware Address Tag',
                line: expr.line || node.line || 1,
                file: filePath,
                message: `Bitwise AND mask '${rightRaw}' on tagged pointer '${leftName}' strips top tag bits. Dereferencing the stripped pointer on an MTE-protected page causes immediate tag check failure.`,
                cwe: 'CWE-119',
                owasp: 'A08:2026 - Software and Data Integrity Failures',
                mteViolationType: MteFindingType.TAG_STRIPPING,
                cvss: {
                  score: 8.0,
                  severity: 'HIGH',
                  vector: 'CVSS:3.1/AV:L/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H',
                },
              });

              if (varName) {
                ptrMap.set(varName, {
                  state: 'TAG_STRIPPED',
                  name: varName,
                  line: node.line || 1,
                });
              }
            }
          }
        }

        // Detect dereference of pointer before set_tag
        if (
          node.type === 'UnaryExpression' &&
          (node.operator === '*' || node.operator === 'deref')
        ) {
          const targetName = node.argument?.name;
          if (targetName && ptrMap.has(targetName)) {
            const info = ptrMap.get(targetName);
            if (info.state === 'TAG_GENERATED' && !info.committed) {
              findings.push({
                ruleId: 'C-SEC-021',
                title: 'MTE Tag Desynchronization: Untagged Granule Dereferenced Before Set-Tag',
                line: node.line || 1,
                file: filePath,
                message: `Pointer '${targetName}' holding address tag dereferenced before writing allocation tag to memory granule via __arm_mte_set_tag(). Triggers synchronous SEGV_MTESERR hardware fault.`,
                cwe: 'CWE-119',
                owasp: 'A08:2026 - Software and Data Integrity Failures',
                mteViolationType: MteFindingType.MISSING_SET_TAG,
                cvss: {
                  score: 8.2,
                  severity: 'HIGH',
                  vector: 'CVSS:3.1/AV:L/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H',
                },
              });
            } else if (info.state === 'TAG_STRIPPED') {
              findings.push({
                ruleId: 'C-SEC-021',
                title: 'MTE Untagged Dereference: Access via Stripped Pointer on MTE Page',
                line: node.line || 1,
                file: filePath,
                message: `Dereference of stripped untagged pointer '${targetName}' on MTE-protected allocation. Hardware tag comparator will trap with SEGV_MTESERR.`,
                cwe: 'CWE-119',
                owasp: 'A08:2026 - Software and Data Integrity Failures',
                mteViolationType: MteFindingType.UNTAGGED_DEREFERENCE,
                cvss: {
                  score: 8.2,
                  severity: 'HIGH',
                  vector: 'CVSS:3.1/AV:L/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H',
                },
              });
            }
          }
        }

        // Assignment dereference (*p = val)
        if (node.type === 'AssignmentExpression') {
          const lhs = node.left;
          if (lhs && lhs.type === 'UnaryExpression' && (lhs.operator === '*' || lhs.operator === 'deref')) {
            const targetName = lhs.argument?.name;
            if (targetName && ptrMap.has(targetName)) {
              const info = ptrMap.get(targetName);
              if (info.state === 'TAG_GENERATED' && !info.committed) {
                findings.push({
                  ruleId: 'C-SEC-021',
                  title: 'MTE Tag Desynchronization: Memory Write Prior to __arm_mte_set_tag()',
                  line: node.line || 1,
                  file: filePath,
                  message: `Memory write through '${targetName}' before committing tag to memory granules via __arm_mte_set_tag(). Triggers synchronous hardware tag check failure.`,
                  cwe: 'CWE-119',
                  owasp: 'A08:2026 - Software and Data Integrity Failures',
                  mteViolationType: MteFindingType.MISSING_SET_TAG,
                  cvss: {
                    score: 8.2,
                    severity: 'HIGH',
                    vector: 'CVSS:3.1/AV:L/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H',
                  },
                });
              } else if (info.state === 'TAG_STRIPPED') {
                findings.push({
                  ruleId: 'C-SEC-021',
                  title: 'MTE Untagged Dereference: Write via Stripped Pointer on MTE Page',
                  line: node.line || 1,
                  file: filePath,
                  message: `Memory write through stripped untagged pointer '${targetName}' on MTE-protected allocation. Triggers synchronous hardware tag check abort.`,
                  cwe: 'CWE-119',
                  owasp: 'A08:2026 - Software and Data Integrity Failures',
                  mteViolationType: MteFindingType.UNTAGGED_DEREFERENCE,
                  cvss: {
                    score: 8.2,
                    severity: 'HIGH',
                    vector: 'CVSS:3.1/AV:L/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H',
                  },
                });
              }
            }
          }
        }
      },
    });
  }
}
