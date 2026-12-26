// C-SEC-012: Insecure Temporary File Creation (tmpnam, tempnam, mktemp)
// CWE-377: Insecure Temporary File
// OWASP: A01:2026 - Broken Access Control

import { walk } from '../core/c_ast_parser.mjs';

const INSECURE_TEMP_FUNCTIONS = new Set(['tmpnam', 'tempnam', 'mktemp']);

export const rule = {
  id: 'C-SEC-012',
  name: 'Insecure Temporary File Creation',
  cwe: 'CWE-377',
  owasp: 'A01:2026 - Broken Access Control',
  cvss: {
    score: 7.8,
    severity: 'HIGH',
    vector: 'CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H',
  },

  check(ast, context) {
    const findings = [];

    walk(ast, {
      enter(node) {
        if (
          node.type === 'CallExpression' &&
          node.callee.type === 'Identifier' &&
          INSECURE_TEMP_FUNCTIONS.has(node.callee.name)
        ) {
          const fnName = node.callee.name;
          findings.push({
            ruleId: 'C-SEC-012',
            title: `Insecure Temporary File Creation via ${fnName}()`,
            line: node.line,
            function: fnName,
            message: `Obsolete and insecure temporary file creation function '${fnName}()' called at line ${node.line}. These functions create predictable file names prone to symlink attacks and race conditions. Replace with atomic 'mkstemp()' or 'open()' with O_CREAT | O_EXCL flags and mode 0600.`,
            cwe: 'CWE-377',
            cvss: rule.cvss,
            owasp: rule.owasp,
          });
        }
      },
    });

    return findings;
  },
};
