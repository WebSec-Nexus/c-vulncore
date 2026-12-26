// C-SEC-011: Out-of-Bounds Memory Read/Write (Heartbleed class length mismatch)
// CWE-125: Out-of-bounds Read
// OWASP: A08:2026 - Software and Data Integrity Failures

import { walk } from '../core/c_ast_parser.mjs';

export const rule = {
  id: 'C-SEC-011',
  name: 'Out-of-Bounds Memory Read/Write',
  cwe: 'CWE-125',
  owasp: 'A08:2026 - Software and Data Integrity Failures',
  cvss: {
    score: 8.2,
    severity: 'HIGH',
    vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:L',
  },

  check(ast, context) {
    const findings = [];
    const lengthBoundsChecks = new Set();

    // Check for bounds validation like if (payload_len > sizeof(src)) or if (len > actual_len)
    walk(ast, {
      enter(node) {
        if (node.type === 'IfStatement') {
          const lineStr = context.getLineText(node.test.line);
          if (
            lineStr.includes('sizeof') ||
            lineStr.includes('>') ||
            lineStr.includes('<') ||
            lineStr.includes('MAX')
          ) {
            lengthBoundsChecks.add(node.test.line);
          }
        }
      },
    });

    walk(ast, {
      enter(node) {
        if (
          node.type === 'CallExpression' &&
          node.callee.type === 'Identifier' &&
          (node.callee.name === 'memcpy' || node.callee.name === 'memmove') &&
          node.args.length >= 3
        ) {
          const fnName = node.callee.name;
          const lengthArg = node.args[2];

          // If length argument is a variable identifier and not sizeof(...)
          if (
            lengthArg &&
            lengthArg.type === 'Identifier' &&
            lengthArg.name !== 'sizeof'
          ) {
            const hasGuard = Array.from(lengthBoundsChecks).some(
              (l) => l < node.line && node.line - l <= 8
            );

            if (!hasGuard) {
              findings.push({
                ruleId: 'C-SEC-011',
                title: 'Out-of-Bounds Memory Read (Heartbleed class)',
                line: node.line,
                function: fnName,
                lengthParam: lengthArg.name,
                message: `'${fnName}()' at line ${node.line} uses untrusted length parameter '${lengthArg.name}' without source buffer bounds verification. Heartbleed-class vulnerability: remote attackers can read beyond heap/stack boundaries.`,
                cwe: 'CWE-125',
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
