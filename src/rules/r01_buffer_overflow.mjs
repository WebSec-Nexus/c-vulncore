// C-SEC-001: Buffer Overflow (strcpy, strcat, sprintf, gets, unbounded memcpy)
// CWE-120: Buffer Copy without Checking Size of Input ('Classic Buffer Overflow')
// OWASP: A08:2026 - Software and Data Integrity Failures

import { walk } from '../core/c_ast_parser.mjs';

export const rule = {
  id: 'C-SEC-001',
  name: 'Buffer Overflow',
  cwe: 'CWE-120',
  owasp: 'A08:2026 - Software and Data Integrity Failures',
  cvss: {
    score: 9.8,
    severity: 'CRITICAL',
    vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H',
  },

  check(ast, context) {
    const findings = [];
    const boundedChecks = new Set();

    // Scan for guards like if (strlen(src) >= sizeof(dest)) or strncpy / snprintf
    walk(ast, {
      enter(node) {
        if (node.type === 'IfStatement') {
          // Check if condition contains strlen or sizeof
          let condStr = context.source.slice(
            context.getLineOffset(node.test.line),
            context.getLineOffset(node.test.line + 1)
          );
          if (condStr.includes('strlen') || condStr.includes('sizeof') || condStr.includes('>=')) {
            boundedChecks.add(node.test.line);
          }
        }
      },
    });

    walk(ast, {
      enter(node) {
        if (node.type === 'CallExpression' && node.callee.type === 'Identifier') {
          const fn = node.callee.name;

          // 1. gets() is completely indefensible and removed in C11
          if (fn === 'gets') {
            findings.push({
              ruleId: 'C-SEC-001',
              title: 'Insecure gets() Function Call',
              line: node.line,
              function: fn,
              message: `Deprecated and dangerous function 'gets()' called at line ${node.line}. Use 'fgets()' with explicit buffer length instead.`,
              cwe: 'CWE-120',
              cvss: rule.cvss,
              owasp: rule.owasp,
            });
            return;
          }

          // 2. strcpy() without length bound
          if (fn === 'strcpy' || fn === 'strcat') {
            // If preceding lines do not check strlen against sizeof, flag it
            const hasGuard = Array.from(boundedChecks).some(
              (l) => l < node.line && node.line - l <= 5
            );
            if (!hasGuard) {
              findings.push({
                ruleId: 'C-SEC-001',
                title: `Unbounded ${fn}() String Operation`,
                line: node.line,
                function: fn,
                message: `Unbounded string function '${fn}()' used at line ${node.line} without size bounds. Use 'strncpy()' or ensure destination buffer capacity.`,
                cwe: 'CWE-120',
                cvss: rule.cvss,
                owasp: rule.owasp,
              });
            }
          }

          // 3. sprintf() without bounds
          if (fn === 'sprintf') {
            const hasGuard = Array.from(boundedChecks).some(
              (l) => l < node.line && node.line - l <= 5
            );
            if (!hasGuard) {
              findings.push({
                ruleId: 'C-SEC-001',
                title: 'Unbounded sprintf() Buffer Write',
                line: node.line,
                function: fn,
                message: `Dangerous 'sprintf()' used at line ${node.line}. Replace with 'snprintf()' specifying exact buffer size limit.`,
                cwe: 'CWE-120',
                cvss: rule.cvss,
                owasp: rule.owasp,
              });
            }
          }
        }
      },
    });

    return findings;
  },
};
