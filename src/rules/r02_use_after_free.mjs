// C-SEC-002: Use-After-Free (UAF)
// CWE-416: Use After Free
// OWASP: A08:2026 - Software and Data Integrity Failures

import { walk } from '../core/c_ast_parser.mjs';

export const rule = {
  id: 'C-SEC-002',
  name: 'Use-After-Free',
  cwe: 'CWE-416',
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
            freedPointers.set(ptrName, node.line);
            return;
          }

          // Track reassignment ptr = NULL or ptr = malloc(...)
          if (
            node.type === 'AssignmentExpression' &&
            node.left.type === 'Identifier'
          ) {
            const varName = node.left.name;
            if (freedPointers.has(varName)) {
              freedPointers.delete(varName);
            }
            return;
          }

          // Detect member access: ptr->field or ptr.field
          if (node.type === 'MemberExpression') {
            let base = node.object;
            if (base && base.type === 'Identifier' && freedPointers.has(base.name)) {
              const freeLine = freedPointers.get(base.name);
              if (node.line > freeLine) {
                findings.push({
                  ruleId: 'C-SEC-002',
                  title: 'Use-After-Free Pointer Dereference',
                  line: node.line,
                  pointer: base.name,
                  freeLine,
                  message: `Dangling pointer '${base.name}' dereferenced via member access at line ${node.line} after being freed at line ${freeLine}.`,
                  cwe: 'CWE-416',
                  cvss: rule.cvss,
                  owasp: rule.owasp,
                });
                freedPointers.delete(base.name);
              }
            }
          }

          // Detect unary dereference: *ptr
          if (node.type === 'UnaryExpression' && node.operator === '*') {
            let arg = node.argument;
            if (arg && arg.type === 'Identifier' && freedPointers.has(arg.name)) {
              const freeLine = freedPointers.get(arg.name);
              if (node.line > freeLine) {
                findings.push({
                  ruleId: 'C-SEC-002',
                  title: 'Use-After-Free Pointer Dereference',
                  line: node.line,
                  pointer: arg.name,
                  freeLine,
                  message: `Dangling pointer '${arg.name}' dereferenced at line ${node.line} after being freed at line ${freeLine}.`,
                  cwe: 'CWE-416',
                  cvss: rule.cvss,
                  owasp: rule.owasp,
                });
                freedPointers.delete(arg.name);
              }
            }
          }

          // Detect array subscript indexing: ptr[index]
          if (node.type === 'ArrayAccessExpression') {
            let base = node.object;
            if (base && base.type === 'Identifier' && freedPointers.has(base.name)) {
              const freeLine = freedPointers.get(base.name);
              if (node.line > freeLine) {
                findings.push({
                  ruleId: 'C-SEC-002',
                  title: 'Use-After-Free Array Subscript Access',
                  line: node.line,
                  pointer: base.name,
                  freeLine,
                  message: `Dangling pointer '${base.name}' indexed via subscript at line ${node.line} after being freed at line ${freeLine}.`,
                  cwe: 'CWE-416',
                  cvss: rule.cvss,
                  owasp: rule.owasp,
                });
                freedPointers.delete(base.name);
              }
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
