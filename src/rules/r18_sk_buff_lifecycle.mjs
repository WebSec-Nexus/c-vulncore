// C-SEC-018: Linux Kernel Socket Buffer (sk_buff) Lifecycle & Tailroom Defect
// CWE-416: Use After Free
// CWE-476: NULL Pointer Dereference
// CWE-120: Buffer Copy without Checking Size of Input
// Severity: HIGH (CVSS 8.1)

import { walk } from '../core/c_ast_parser.mjs';

const SKB_ALLOC_FUNCS = new Set([
  'alloc_skb',
  'dev_alloc_skb',
  'netdev_alloc_skb',
  'napi_alloc_skb',
  '__netdev_alloc_skb',
]);

const SKB_FREE_FUNCS = new Set([
  'kfree_skb',
  'dev_kfree_skb',
  'dev_kfree_skb_any',
  'dev_kfree_skb_irq',
  'consume_skb',
  'dev_consume_skb_any',
]);

function extractCalleeName(callee) {
  if (!callee) return null;
  if (callee.type === 'Identifier') return callee.name;
  if (callee.type === 'MemberExpression' && callee.property) return callee.property.name;
  return null;
}

function stringifyNode(node) {
  if (!node) return '';
  if (node.type === 'Identifier') return node.name;
  if (node.type === 'Literal') return String(node.value);
  if (node.type === 'MemberExpression') {
    return `${stringifyNode(node.object)}->${stringifyNode(node.property)}`;
  }
  if (node.type === 'BinaryExpression') {
    return `${stringifyNode(node.left)} ${node.operator} ${stringifyNode(node.right)}`;
  }
  return JSON.stringify(node);
}

export const rule = {
  id: 'C-SEC-018',
  name: 'Linux Kernel Socket Buffer (sk_buff) Lifecycle & Tailroom Defect',
  cwe: 'CWE-416',
  owasp: 'A08:2026 - Software and Data Integrity Failures',
  cvss: {
    score: 8.1,
    severity: 'HIGH',
    vector: 'CVSS:3.1/AV:A/AC:L/PR:N/UI:N/S:U/C:N/I:H/A:H',
  },

  check(ast, context) {
    const findings = [];

    function analyzeFunction(fnNode) {
      const skbVars = new Set();
      const allocatedSkbs = new Map(); // skbVar -> { line, checked: false }
      const freedSkbs = new Map(); // skbVar -> line
      const tailroomCheckedSkbs = new Set();
      const headroomCheckedSkbs = new Set();

      // Register parameters of type sk_buff
      for (const p of fnNode.params || []) {
        const typeStr = (p.type || '').toLowerCase();
        if (typeStr.includes('sk_buff') || p.name === 'skb') {
          skbVars.add(p.name);
        }
      }

      // First pass: track allocations, null checks, and headroom/tailroom checks
      walk(fnNode.body, {
        enter(node) {
          if (node !== fnNode.body && (node.type === 'FunctionDeclaration' || node.type === 'FunctionPrototype')) {
            return;
          }

          // 1. Detect Variable Declarations: struct sk_buff *skb = alloc_skb(...);
          if (node.type === 'VariableDeclaration') {
            const typeStr = (node.dataType || '').toLowerCase();
            const isSkbType = typeStr.includes('sk_buff');

            for (const decl of node.declarators || []) {
              if (isSkbType || decl.name === 'skb') {
                skbVars.add(decl.name);
              }

              if (decl.init && decl.init.type === 'CallExpression') {
                const callee = extractCalleeName(decl.init.callee);
                if (SKB_ALLOC_FUNCS.has(callee)) {
                  skbVars.add(decl.name);
                  allocatedSkbs.set(decl.name, { line: node.line, checked: false });
                }
              }
            }
          }

          // 2. Detect Assignment: skb = dev_alloc_skb(...);
          if (node.type === 'AssignmentExpression' && node.left.type === 'Identifier') {
            const varName = node.left.name;
            if (node.right && node.right.type === 'CallExpression') {
              const callee = extractCalleeName(node.right.callee);
              if (SKB_ALLOC_FUNCS.has(callee)) {
                skbVars.add(varName);
                allocatedSkbs.set(varName, { line: node.line, checked: false });
              }
            }
          }

          // 3. Track Conditionals: if (!skb) or if (skb_tailroom(skb) < len)
          if (node.type === 'IfStatement') {
            const condStr = stringifyNode(node.test);

            // Null check
            for (const [varName, info] of allocatedSkbs.entries()) {
              if (
                condStr.includes(`!${varName}`) ||
                condStr.includes(`${varName} == NULL`) ||
                condStr.includes(`${varName} == 0`) ||
                condStr.includes(`${varName} != NULL`) ||
                condStr.includes(varName)
              ) {
                info.checked = true;
              }
            }

            // Tailroom / Headroom check
            for (const varName of skbVars) {
              if (condStr.includes(`skb_tailroom(${varName})`) || condStr.includes(`skb_tailroom`) || condStr.includes('tailroom')) {
                tailroomCheckedSkbs.add(varName);
              }
              if (condStr.includes(`skb_headroom(${varName})`) || condStr.includes(`skb_headroom`) || condStr.includes('headroom')) {
                headroomCheckedSkbs.add(varName);
              }
            }
          }
        },
      });

      // Second pass: audit calls and dereferences
      walk(fnNode.body, {
        enter(node) {
          if (node !== fnNode.body && (node.type === 'FunctionDeclaration' || node.type === 'FunctionPrototype')) {
            return;
          }

          // 4. Free calls: kfree_skb(skb);
          if (node.type === 'CallExpression') {
            const callee = extractCalleeName(node.callee);

            if (SKB_FREE_FUNCS.has(callee)) {
              if (node.args && node.args.length > 0 && node.args[0].type === 'Identifier') {
                const varName = node.args[0].name;
                freedSkbs.set(varName, node.line);
              }
              return;
            }

            // 5. Use after free in function calls: netif_rx(skb) after kfree_skb(skb)
            if (node.args && node.args.length > 0) {
              for (const arg of node.args) {
                if (arg.type === 'Identifier' && freedSkbs.has(arg.name)) {
                  const freeLine = freedSkbs.get(arg.name);
                  if (node.line > freeLine) {
                    findings.push({
                      ruleId: 'C-SEC-018',
                      ruleName: 'Linux Kernel Socket Buffer (sk_buff) Lifecycle & Tailroom Defect',
                      severity: 'HIGH',
                      cwe: 'CWE-416',
                      line: node.line || fnNode.line,
                      column: node.column || 1,
                      message: `Use-After-Free: Socket buffer '${arg.name}' passed to '${callee}()' at line ${node.line} after being freed by 'kfree_skb()' at line ${freeLine}.`,
                      snippet: context.getLineText ? context.getLineText(node.line) : `${callee}(${arg.name});`,
                      recommendation: `Do not access or pass 'sk_buff' pointers after calling kfree_skb/dev_kfree_skb. Set the pointer to NULL immediately after release.`,
                    });
                    freedSkbs.delete(arg.name);
                  }
                }
              }
            }

            // 6. Buffer expansion without tailroom/headroom checks: skb_put(skb, len)
            if (callee === 'skb_put' && node.args && node.args[0] && node.args[0].type === 'Identifier') {
              const varName = node.args[0].name;
              if (skbVars.has(varName) && !tailroomCheckedSkbs.has(varName)) {
                findings.push({
                  ruleId: 'C-SEC-018',
                  ruleName: 'Linux Kernel Socket Buffer (sk_buff) Lifecycle & Tailroom Defect',
                  severity: 'HIGH',
                  cwe: 'CWE-120',
                  line: node.line || fnNode.line,
                  column: node.column || 1,
                  message: `'skb_put(${varName}, ...)' called without validating available tailroom via 'skb_tailroom(${varName})'. Triggers kernel panic or buffer overrun if packet exceeds allocated capacity.`,
                  snippet: context.getLineText ? context.getLineText(node.line) : `skb_put(${varName}, ...);`,
                  recommendation: `Check 'if (skb_tailroom(${varName}) < len) return -ENOMEM;' before invoking skb_put().`,
                });
                tailroomCheckedSkbs.add(varName); // Report once per skb
              }
            }

            if (callee === 'skb_push' && node.args && node.args[0] && node.args[0].type === 'Identifier') {
              const varName = node.args[0].name;
              if (skbVars.has(varName) && !headroomCheckedSkbs.has(varName)) {
                findings.push({
                  ruleId: 'C-SEC-018',
                  ruleName: 'Linux Kernel Socket Buffer (sk_buff) Lifecycle & Tailroom Defect',
                  severity: 'HIGH',
                  cwe: 'CWE-120',
                  line: node.line || fnNode.line,
                  column: node.column || 1,
                  message: `'skb_push(${varName}, ...)' called without validating available headroom via 'skb_headroom(${varName})'. Triggers kernel panic if packet header exceeds allocated headroom.`,
                  snippet: context.getLineText ? context.getLineText(node.line) : `skb_push(${varName}, ...);`,
                  recommendation: `Check 'if (skb_headroom(${varName}) < len) return -ENOMEM;' before invoking skb_push().`,
                });
                headroomCheckedSkbs.add(varName);
              }
            }
          }

          // 7. Member access dereference: skb->data or skb->len
          if (node.type === 'MemberExpression') {
            let base = node.object;
            while (base && base.type === 'MemberExpression') {
              base = base.object;
            }

            if (base && base.type === 'Identifier') {
              const varName = base.name;

              // UAF on member access
              if (freedSkbs.has(varName)) {
                const freeLine = freedSkbs.get(varName);
                if (node.line > freeLine) {
                  findings.push({
                    ruleId: 'C-SEC-018',
                    ruleName: 'Linux Kernel Socket Buffer (sk_buff) Lifecycle & Tailroom Defect',
                    severity: 'HIGH',
                    cwe: 'CWE-416',
                    line: node.line || fnNode.line,
                    column: node.column || 1,
                    message: `Use-After-Free: Member access '${varName}->${node.property?.name || '...'}' on socket buffer freed at line ${freeLine}.`,
                    snippet: context.getLineText ? context.getLineText(node.line) : `${varName}->${node.property?.name};`,
                    recommendation: `Eliminate accesses to '${varName}' after release or reallocate before use.`,
                  });
                  freedSkbs.delete(varName);
                }
              }

              // NULL dereference on unchecked allocation
              if (allocatedSkbs.has(varName)) {
                const info = allocatedSkbs.get(varName);
                if (!info.checked && node.line > info.line) {
                  findings.push({
                    ruleId: 'C-SEC-018',
                    ruleName: 'Linux Kernel Socket Buffer (sk_buff) Lifecycle & Tailroom Defect',
                    severity: 'HIGH',
                    cwe: 'CWE-476',
                    line: node.line || fnNode.line,
                    column: node.column || 1,
                    message: `Dereference of socket buffer '${varName}' allocated at line ${info.line} without NULL verification. alloc_skb() can return NULL under memory pressure.`,
                    snippet: context.getLineText ? context.getLineText(node.line) : `${varName}->${node.property?.name};`,
                    recommendation: `Check 'if (!${varName}) return -ENOMEM;' immediately after allocation.`,
                  });
                  allocatedSkbs.delete(varName);
                }
              }
            }
          }
        },
      });
    }

    walk(ast, {
      enter(node) {
        if (node.type === 'FunctionDeclaration' && node.body) {
          analyzeFunction(node);
        }
      },
    });

    return findings;
  },
};
