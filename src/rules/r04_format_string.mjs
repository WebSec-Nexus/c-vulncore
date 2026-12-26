// C-SEC-004: Format String Vulnerability (printf, syslog with variable format)
// CWE-134: Use of Externally-Controlled Format String
// OWASP: A05:2026 - Injection

import { walk } from '../core/c_ast_parser.mjs';

const FORMAT_FUNCTIONS = {
  printf: 0,
  fprintf: 1,
  sprintf: 1,
  snprintf: 2,
  syslog: 1,
  dprintf: 1,
};

export const rule = {
  id: 'C-SEC-004',
  name: 'Format String Vulnerability',
  cwe: 'CWE-134',
  owasp: 'A05:2026 - Injection',
  cvss: {
    score: 9.8,
    severity: 'CRITICAL',
    vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H',
  },

  check(ast, context) {
    const findings = [];

    walk(ast, {
      enter(node) {
        if (
          node.type === 'CallExpression' &&
          node.callee.type === 'Identifier' &&
          FORMAT_FUNCTIONS[node.callee.name] !== undefined
        ) {
          const fnName = node.callee.name;
          const fmtIndex = FORMAT_FUNCTIONS[fnName];

          if (node.args.length > fmtIndex) {
            const fmtArg = node.args[fmtIndex];
            // If the format argument is NOT a string literal
            if (fmtArg.type !== 'Literal' || !fmtArg.isString) {
              findings.push({
                ruleId: 'C-SEC-004',
                title: 'Format String Vulnerability',
                line: node.line,
                function: fnName,
                message: `Variable format argument passed to '${fnName}()' at line ${node.line}. Untrusted format specifiers allow arbitrary memory read/write. Use '${fnName}("%s", ...)' instead.`,
                cwe: 'CWE-134',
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
