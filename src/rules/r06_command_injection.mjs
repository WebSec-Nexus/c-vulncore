// C-SEC-006: Command Injection (system, popen with concatenated input)
// CWE-78: Improper Neutralization of Special Elements used in an OS Command ('OS Command Injection')
// OWASP: A05:2026 - Injection

import { walk } from '../core/c_ast_parser.mjs';

export const rule = {
  id: 'C-SEC-006',
  name: 'Command Injection',
  cwe: 'CWE-78',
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
          (node.callee.name === 'system' || node.callee.name === 'popen')
        ) {
          const fnName = node.callee.name;
          const cmdArg = node.args[0];

          // If argument is a variable identifier or non-constant string
          if (!cmdArg || cmdArg.type !== 'Literal' || !cmdArg.isString) {
            findings.push({
              ruleId: 'C-SEC-006',
              title: `Command Injection via ${fnName}()`,
              line: node.line,
              function: fnName,
              message: `Dynamic shell invocation via '${fnName}()' at line ${node.line}. Shell command constructed from variable input allows remote command execution. Use 'execve()' with explicit argument vectors instead of invoking a shell.`,
              cwe: 'CWE-78',
              cvss: rule.cvss,
              owasp: rule.owasp,
            });
          }
        }
      },
    });

    return findings;
  },
};
