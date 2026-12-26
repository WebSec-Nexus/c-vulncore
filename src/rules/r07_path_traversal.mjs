// C-SEC-007: Path Traversal & TOCTOU Symlink Races
// CWE-22: Improper Limitation of a Pathname to a Restricted Directory ('Path Traversal')
// OWASP: A01:2026 - Broken Access Control

import { walk } from '../core/c_ast_parser.mjs';

function getCalleeName(callee) {
  if (!callee) return null;
  if (callee.type === 'Identifier') return callee.name;
  if (callee.type === 'UnaryExpression') return getCalleeName(callee.argument);
  return null;
}

export const rule = {
  id: 'C-SEC-007',
  name: 'Path Traversal & TOCTOU',
  cwe: 'CWE-22',
  owasp: 'A01:2026 - Broken Access Control',
  cvss: {
    score: 8.6,
    severity: 'HIGH',
    vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:N',
  },

  check(ast, context) {
    const findings = [];
    const sanitizedPaths = new Set();
    const noFollowFlags = new Set();

    // Check for realpath() canonicalization or O_NOFOLLOW
    walk(ast, {
      enter(node) {
        if (node.type === 'CallExpression') {
          const fnName = getCalleeName(node.callee);
          if (fnName === 'realpath') {
            sanitizedPaths.add(node.line);
          }
        }
        if (node.type === 'BinaryExpression' || node.type === 'Identifier') {
          const text = context.getLineText(node.line);
          if (text.includes('O_NOFOLLOW')) {
            noFollowFlags.add(node.line);
          }
        }
      },
    });

    walk(ast, {
      enter(node) {
        if (node.type === 'CallExpression') {
          const fnName = getCalleeName(node.callee);
          if (fnName === 'fopen' || fnName === 'open') {
            const pathArg = node.args[0];

            // If path is variable and not sanitized with realpath or O_NOFOLLOW
            if (pathArg && (pathArg.type !== 'Literal' || !pathArg.isString)) {
              const hasRealpath = Array.from(sanitizedPaths).some(
                (l) => l < node.line && node.line - l <= 20
              );
              const hasNoFollow = noFollowFlags.has(node.line);

              if (!hasRealpath && !hasNoFollow) {
                findings.push({
                  ruleId: 'C-SEC-007',
                  title: 'Path Traversal & Symlink Race Condition',
                  line: node.line,
                  function: fnName,
                  message: `File access via '${fnName}()' at line ${node.line} uses untrusted path without canonicalization ('realpath') or 'O_NOFOLLOW'. Protect against directory traversal ('../') and symlink TOCTOU attacks.`,
                  cwe: 'CWE-22',
                  cvss: rule.cvss,
                  owasp: rule.owasp,
                });
              }
            }
          }
        }
      },
    });

    return findings;
  },
};
