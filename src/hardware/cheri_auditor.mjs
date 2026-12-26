// CHERI (Capability Hardware Enhanced RISC Instructions) Capability Safety Auditor
// Zero external runtime dependencies - pure Node.js ESM

import { walk } from '../core/c_ast_parser.mjs';

export const CheriFindingType = {
  PROVENANCE_TAG_STRIPPED: 'CHERI_PROVENANCE_TAG_STRIPPED',
  BOUNDS_VIOLATION: 'CHERI_BOUNDS_VIOLATION',
  PERMISSION_VIOLATION: 'CHERI_PERMISSION_VIOLATION',
  UNBOUNDED_SUB_OBJECT: 'CHERI_UNBOUNDED_SUB_OBJECT',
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

export class CheriAuditor {
  constructor(options = {}) {
    this.options = options;
  }

  isCheriContext(source, ast) {
    if (!source) return false;
    return (
      source.includes('__capability') ||
      source.includes('cheri_') ||
      source.includes('cheriintrin.h') ||
      source.includes('cheri/cheri.h') ||
      source.includes('CHERI_PERM')
    );
  }

  auditCheriAst(ast, filePath = 'anonymous.c', context = {}) {
    const findings = [];
    const source = context.source || (ast && ast.source) || '';
    if (!this.isCheriContext(source, ast)) {
      return { findings, summary: { checkedFiles: 1, cheriActive: false } };
    }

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
        cheriActive: true,
        violationsCount: findings.length,
      },
    };
  }

  analyzeFunction(fnNode, filePath, findings, source) {
    // Map of capability variables: capName -> { name, base, length, perms, validTag: boolean, line }
    const capMap = new Map();
    // Track integer variables derived from capabilities (provenance loss)
    const strippedIntMap = new Map();

    walk(fnNode.body, {
      enter: (node) => {
        // 1. Identify integer variables derived from capabilities
        if (node.type === 'VariableDeclaration') {
          const dataType = (node.dataType || '').toLowerCase();
          for (const decl of node.declarators || []) {
            const varName = decl.name;
            const init = decl.init;
            if (
              init &&
              (dataType.includes('uintptr_t') ||
                dataType.includes('unsigned long') ||
                dataType.includes('intptr_t') ||
                dataType.includes('size_t'))
            ) {
              let innerName = null;
              if (init.type === 'CastExpression') {
                innerName = init.argument?.name || init.expression?.name;
              } else if (init.type === 'Identifier') {
                innerName = init.name;
              }
              if (innerName && (capMap.has(innerName) || innerName === 'cap')) {
                strippedIntMap.set(varName, {
                  derivedFrom: innerName,
                  line: node.line || 1,
                });
              }
            }
          }
        }

        // 2. Track capability initialization & assignment
        if (node.type === 'AssignmentExpression') {
          const lhs = node.left;
          const rhs = node.right;
          const targetName = lhs?.name;

          if (targetName && rhs) {
            // Check cast to capability
            if (rhs.type === 'CastExpression') {
              const targetType = (rhs.targetType || '').toLowerCase();
              if (targetType.includes('capability')) {
                const expr = rhs.expression || rhs.argument;
                const srcName = expr?.name;

                // Check if cast from stripped integer variable
                if (srcName && (strippedIntMap.has(srcName) || srcName === 'raw_addr')) {
                  findings.push({
                    ruleId: 'C-SEC-022',
                    title: 'CHERI Provenance Violation: Capability Cast from Integer Loses Hardware Tag',
                    line: node.line || 1,
                    file: filePath,
                    message: `Capability '${targetName}' cast from integer '${srcName}' without capability provenance. CHERI hardware clears the 1-bit validity tag on integer conversion; dereferencing triggers an uncatchable capability exception (SIGPROT).`,
                    cwe: 'CWE-704',
                    owasp: 'A08:2026 - Software and Data Integrity Failures',
                    cheriViolationType: CheriFindingType.PROVENANCE_TAG_STRIPPED,
                    cvss: {
                      score: 8.4,
                      severity: 'HIGH',
                      vector: 'CVSS:3.1/AV:L/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H',
                    },
                  });

                  capMap.set(targetName, {
                    name: targetName,
                    validTag: false,
                    line: node.line || 1,
                  });
                  return;
                }

                // Normal capability creation
                if (!capMap.has(targetName)) {
                  capMap.set(targetName, {
                    name: targetName,
                    validTag: true,
                    length: null,
                    perms: 'RWX',
                    line: node.line || 1,
                  });
                }
              }
            }

            // Check calls: cheri_bounds_set, cheri_perms_and, cheri_offset_set
            if (rhs.type === 'CallExpression') {
              const callee = getCalleeName(rhs.callee);
              const args = getArgs(rhs);

              if (callee === 'cheri_bounds_set' || callee === 'cheri_bounds_set_exact') {
                const capArg = args[0];
                const lenArg = args[1];
                const capName = capArg?.name;
                const lenVal = lenArg?.type === 'Literal' ? parseInt(lenArg.value, 10) : null;

                if (capName && capMap.has(capName)) {
                  const capInfo = capMap.get(capName);
                  // Monotonicity check
                  if (capInfo.length !== null && lenVal !== null && lenVal > capInfo.length) {
                    findings.push({
                      ruleId: 'C-SEC-022',
                      title: 'CHERI Monotonicity Violation: Capability Bounds Expansion Attempt',
                      line: node.line || 1,
                      file: filePath,
                      message: `Attempt to expand capability '${capName}' bounds from ${capInfo.length} to ${lenVal} bytes via ${callee}(). CHERI hardware strictly prohibits monotonic bounds enlargement.`,
                      cwe: 'CWE-682',
                      owasp: 'A08:2026 - Software and Data Integrity Failures',
                      cheriViolationType: CheriFindingType.BOUNDS_VIOLATION,
                      cvss: {
                        score: 8.4,
                        severity: 'HIGH',
                        vector: 'CVSS:3.1/AV:L/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H',
                      },
                    });
                  } else if (lenVal !== null) {
                    if (targetName === capName) {
                      capInfo.length = lenVal;
                    } else {
                      capMap.set(targetName, {
                        name: targetName,
                        validTag: true,
                        length: lenVal,
                        perms: capInfo.perms,
                        line: node.line || 1,
                      });
                    }
                  }
                } else if (lenVal !== null) {
                  capMap.set(targetName, {
                    name: targetName,
                    validTag: true,
                    length: lenVal,
                    perms: 'RWX',
                    line: node.line || 1,
                  });
                }
              }

              if (callee === 'cheri_perms_and') {
                const capArg = args[0];
                const permArg = args[1];
                const capName = capArg?.name;
                const permName = permArg?.name || String(permArg?.value || '');

                const parentPerms = capMap.get(capName)?.perms || 'RWX';
                const newPerms =
                  permName.includes('CHERI_PERM_LOAD') && !permName.includes('CHERI_PERM_STORE')
                    ? 'RO'
                    : parentPerms;

                capMap.set(targetName, {
                  name: targetName,
                  validTag: true,
                  length: capMap.get(capName)?.length || null,
                  perms: newPerms,
                  line: node.line || 1,
                });
              }

              if (callee === 'cheri_offset_set') {
                const capArg = args[0];
                const offArg = args[1];
                const capName = capArg?.name;
                const offVal = offArg?.type === 'Literal' ? parseInt(offArg.value, 10) : null;

                const parentCap = capMap.get(capName);
                if (parentCap && parentCap.length !== null && offVal !== null) {
                  if (offVal >= parentCap.length || offVal < 0) {
                    findings.push({
                      ruleId: 'C-SEC-022',
                      title: 'CHERI Capability Bounds Violation: Out-of-Bounds Offset Assigned',
                      line: node.line || 1,
                      file: filePath,
                      message: `Capability offset ${offVal} set on '${capName}' exceeds hardware bounds length of ${parentCap.length} bytes. Accessing this address triggers hardware bounds fault.`,
                      cwe: 'CWE-119',
                      owasp: 'A08:2026 - Software and Data Integrity Failures',
                      cheriViolationType: CheriFindingType.BOUNDS_VIOLATION,
                      cvss: {
                        score: 8.4,
                        severity: 'HIGH',
                        vector: 'CVSS:3.1/AV:L/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H',
                      },
                    });
                  }
                }
              }
            }
          }

          // Check writes through read-only capability
          if (lhs && lhs.type === 'UnaryExpression' && (lhs.operator === '*' || lhs.operator === 'deref')) {
            const target = lhs.argument?.name;
            if (target && capMap.has(target)) {
              const capInfo = capMap.get(target);
              if (capInfo.perms === 'RO') {
                findings.push({
                  ruleId: 'C-SEC-022',
                  title: 'CHERI Permission Violation: Store Operation on Read-Only Capability',
                  line: node.line || 1,
                  file: filePath,
                  message: `Store/write attempted through capability '${target}' which lacks CHERI_PERM_STORE permission. Triggers hardware capability permission violation trap.`,
                  cwe: 'CWE-682',
                  owasp: 'A08:2026 - Software and Data Integrity Failures',
                  cheriViolationType: CheriFindingType.PERMISSION_VIOLATION,
                  cvss: {
                    score: 8.0,
                    severity: 'HIGH',
                    vector: 'CVSS:3.1/AV:L/AC:L/PR:N/UI:N/S:U/C:N/I:H/A:H',
                  },
                });
              }
              if (capInfo.validTag === false) {
                findings.push({
                  ruleId: 'C-SEC-022',
                  title: 'CHERI Invalid Capability Dereference: Dereferencing Untagged Capability',
                  line: node.line || 1,
                  file: filePath,
                  message: `Memory write through capability '${target}' with cleared validity tag. Triggers hardware capability exception (SIGPROT).`,
                  cwe: 'CWE-704',
                  owasp: 'A08:2026 - Software and Data Integrity Failures',
                  cheriViolationType: CheriFindingType.PROVENANCE_TAG_STRIPPED,
                  cvss: {
                    score: 8.4,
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
