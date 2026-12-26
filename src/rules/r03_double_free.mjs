// C-SEC-003: Double Free
// CWE-415: Double Free
// OWASP: A08:2026 - Software and Data Integrity Failures

import { walk } from '../core/c_ast_parser.mjs';

export const rule = {
  id: 'C-SEC-003',
  name: 'Double Free',
  cwe: 'CWE-415',
  owasp: 'A08:2026 - Software and Data Integrity Failures',
  cvss: {
    score: 8.8,
    severity: 'HIGH',
    vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H',
  },

  check(ast, context) {
    const findings = [];

    function analyzeBlock(blockNode) {
      const freedPointers = new Map(); // ptrName -> line freed

      walk(blockNode, {
        enter(node) {
          if (node !== blockNode && node.type === 'FunctionDeclaration') {
            return;
          }

          // Track free(ptr)
          if (
            node.type === 'CallExpression' &&
            node.callee.type === 'Identifier' &&
            node.callee.name === 'free' &&
            node.args.length > 0 &&
            node.args[0].type === 'Identifier'
          ) {
            const ptrName = node.args[0].name;
            if (freedPointers.has(ptrName)) {
              const prevLine = freedPointers.get(ptrName);
              findings.push({
                ruleId: 'C-SEC-003',
                title: 'Double Free Vulnerability',
                line: node.line,
                pointer: ptrName,
                firstFreeLine: prevLine,
                message: `Pointer '${ptrName}' was freed a second time at line ${node.line} (previously freed at line ${prevLine}). Set pointer to NULL after freeing.`,
                cwe: 'CWE-415',
                cvss: rule.cvss,
                owasp: rule.owasp,
              });
            } else {
              freedPointers.set(ptrName, node.line);
            }
            return;
          }

          // Track reassignment ptr = NULL; or ptr = ...
          if (
            node.type === 'AssignmentExpression' &&
            node.left.type === 'Identifier'
          ) {
            const varName = node.left.name;
            if (freedPointers.has(varName)) {
              freedPointers.delete(varName);
            }
          }
        },
      });
    }

    let hasFunctions = false;
    for (const item of ast.body || []) {
      if (item.type === 'FunctionDeclaration') {
        hasFunctions = true;
        analyzeBlock(item);
      }
    }
    if (!hasFunctions) {
      analyzeBlock(ast);
    }

    return findings;
  },
};
