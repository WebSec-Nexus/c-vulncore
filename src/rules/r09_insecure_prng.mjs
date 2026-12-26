// C-SEC-009: Insecure PRNG (rand, random, srand used in security contexts)
// CWE-338: Use of Cryptographically Weak Pseudo-Random Number Generator (PRNG)
// OWASP: A02:2026 - Cryptographic Failures

import { walk } from '../core/c_ast_parser.mjs';

const WEAK_PRNG = new Set(['rand', 'random', 'srand']);

export const rule = {
  id: 'C-SEC-009',
  name: 'Insecure PRNG in Security Context',
  cwe: 'CWE-338',
  owasp: 'A02:2026 - Cryptographic Failures',
  cvss: {
    score: 7.5,
    severity: 'HIGH',
    vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N',
  },

  check(ast, context) {
    const findings = [];

    walk(ast, {
      enter(node) {
        if (
          node.type === 'CallExpression' &&
          node.callee.type === 'Identifier' &&
          WEAK_PRNG.has(node.callee.name)
        ) {
          const fnName = node.callee.name;
          findings.push({
            ruleId: 'C-SEC-009',
            title: `Cryptographically Weak PRNG (${fnName})`,
            line: node.line,
            function: fnName,
            message: `Weak pseudo-random function '${fnName}()' invoked at line ${node.line}. Linear congruential generators produce predictable sequences vulnerable to recovery attacks. Use 'getrandom()', 'arc4random_buf()', or 'RAND_bytes()' for security-sensitive entropy.`,
            cwe: 'CWE-338',
            cvss: rule.cvss,
            owasp: rule.owasp,
          });
        }
      },
    });

    return findings;
  },
};
