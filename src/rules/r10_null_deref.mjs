// C-SEC-010: Null Pointer Dereference (unchecked malloc return, uninitialized read)
// CWE-476: NULL Pointer Dereference
// OWASP: A08:2026 - Software and Data Integrity Failures

import { walk } from '../core/c_ast_parser.mjs';

function getCalleeName(callee) {
  if (!callee) return null;
  if (callee.type === 'Identifier') return callee.name;
  if (callee.type === 'CastExpression') return getCalleeName(callee.expression);
  if (callee.type === 'UnaryExpression') return getCalleeName(callee.argument);
  return null;
}

const ALLOC_FUNCTIONS = new Set(['malloc', 'calloc', 'realloc']);

export const rule = {
  id: 'C-SEC-010',
  name: 'Null Pointer Dereference',
  cwe: 'CWE-476',
  owasp: 'A08:2026 - Software and Data Integrity Failures',
  cvss: {
    score: 7.5,
    severity: 'HIGH',
    vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H',
  },

  check(ast, context) {
    const findings = [];

    function analyzeBlock(blockNode) {
      const allocatedPointers = new Map(); // ptrName -> { allocLine, nullChecked: false }

      // First pass for block: identify pointer allocations and NULL checks
      walk(blockNode, {
        enter(node) {
          if (node !== blockNode && node.type === 'FunctionDeclaration') {
            return;
          }

          // VariableDeclaration with init = malloc(...)
          if (node.type === 'VariableDeclaration') {
            for (const d of node.declarators || []) {
              if (d.init && d.init.type === 'CallExpression') {
                const fn = getCalleeName(d.init.callee);
                if (ALLOC_FUNCTIONS.has(fn)) {
                  allocatedPointers.set(d.name, { allocLine: node.line, nullChecked: false });
                }
              }
            }
          }

          // AssignmentExpression: ptr = malloc(...)
          if (
            node.type === 'AssignmentExpression' &&
            node.left.type === 'Identifier' &&
            node.right &&
            node.right.type === 'CallExpression'
          ) {
            const fn = getCalleeName(node.right.callee);
            if (ALLOC_FUNCTIONS.has(fn)) {
              allocatedPointers.set(node.left.name, { allocLine: node.line, nullChecked: false });
            }
          }

          // Null checks: if (!ptr) or if (ptr == NULL) or if (ptr != NULL)
          if (node.type === 'IfStatement') {
            const testText = context.getLineText(node.test.line);
            for (const [ptrName, record] of allocatedPointers.entries()) {
              if (testText.includes(ptrName)) {
                record.nullChecked = true;
              }
            }
          }
        },
      });

      // Second pass for block: check dereferences
      walk(blockNode, {
        enter(node) {
          if (node !== blockNode && node.type === 'FunctionDeclaration') {
            return;
          }

          // Unary dereference: *ptr = ...
          if (node.type === 'UnaryExpression' && node.operator === '*') {
            let arg = node.argument;
            if (arg && arg.type === 'Identifier' && allocatedPointers.has(arg.name)) {
              const rec = allocatedPointers.get(arg.name);
              if (!rec.nullChecked && node.line >= rec.allocLine) {
                findings.push({
                  ruleId: 'C-SEC-010',
                  title: 'Unchecked Null Pointer Dereference',
                  line: node.line,
                  pointer: arg.name,
                  allocLine: rec.allocLine,
                  message: `Pointer '${arg.name}' allocated at line ${rec.allocLine} is dereferenced at line ${node.line} without a preceding NULL check. Memory allocation may fail and return NULL, leading to crash or denial of service.`,
                  cwe: 'CWE-476',
                  cvss: rule.cvss,
                  owasp: rule.owasp,
                });
                allocatedPointers.delete(arg.name); // Report once
              }
            }
          }

          // Member dereference: ptr->field
          if (node.type === 'MemberExpression' && node.pointerDeref) {
            let base = node.object;
            if (base && base.type === 'Identifier' && allocatedPointers.has(base.name)) {
              const rec = allocatedPointers.get(base.name);
              if (!rec.nullChecked && node.line >= rec.allocLine) {
                findings.push({
                  ruleId: 'C-SEC-010',
                  title: 'Unchecked Null Pointer Dereference',
                  line: node.line,
                  pointer: base.name,
                  allocLine: rec.allocLine,
                  message: `Pointer '${base.name}' allocated at line ${rec.allocLine} is dereferenced via '->' at line ${node.line} without a NULL check.`,
                  cwe: 'CWE-476',
                  cvss: rule.cvss,
                  owasp: rule.owasp,
                });
                allocatedPointers.delete(base.name);
              }
            }
          }

          // Array subscript dereference: ptr[0]
          if (node.type === 'ArrayAccessExpression') {
            let base = node.object;
            if (base && base.type === 'Identifier' && allocatedPointers.has(base.name)) {
              const rec = allocatedPointers.get(base.name);
              if (!rec.nullChecked && node.line >= rec.allocLine) {
                findings.push({
                  ruleId: 'C-SEC-010',
                  title: 'Unchecked Null Pointer Dereference',
                  line: node.line,
                  pointer: base.name,
                  allocLine: rec.allocLine,
                  message: `Pointer '${base.name}' allocated at line ${rec.allocLine} is indexed at line ${node.line} without a NULL check.`,
                  cwe: 'CWE-476',
                  cvss: rule.cvss,
                  owasp: rule.owasp,
                });
                allocatedPointers.delete(base.name);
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
