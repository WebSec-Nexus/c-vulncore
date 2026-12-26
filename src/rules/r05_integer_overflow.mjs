// C-SEC-005: Integer Overflow in Allocation (malloc(n * size) without wrap check)
// CWE-190: Integer Overflow or Wraparound
// OWASP: A08:2026 - Software and Data Integrity Failures

import { walk } from '../core/c_ast_parser.mjs';
import { InvariantChecker, VerificationStatus } from '../formal/index.mjs';

function getCalleeName(callee) {
  if (!callee) return null;
  if (callee.type === 'Identifier') return callee.name;
  if (callee.type === 'CastExpression') return getCalleeName(callee.expression);
  if (callee.type === 'UnaryExpression') return getCalleeName(callee.argument);
  return null;
}

export const rule = {
  id: 'C-SEC-005',
  name: 'Integer Overflow in Allocation',
  cwe: 'CWE-190',
  owasp: 'A08:2026 - Software and Data Integrity Failures',
  cvss: {
    score: 8.1,
    severity: 'HIGH',
    vector: 'CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H',
  },

  check(ast, context) {
    const findings = [];
    const overflowChecks = new Set();

    // Look for integer overflow checks like if (count > SIZE_MAX / sizeof(int))
    walk(ast, {
      enter(node) {
        if (node.type === 'IfStatement') {
          const lineStr = context.getLineText(node.test.line);
          if (
            lineStr.includes('SIZE_MAX') ||
            lineStr.includes('INT_MAX') ||
            lineStr.includes('UINT_MAX') ||
            (lineStr.includes('/') && lineStr.includes('>'))
          ) {
            overflowChecks.add(node.test.line);
          }
        }
      },
    });

    walk(ast, {
      enter(node) {
        if (node.type === 'CallExpression') {
          const fnName = getCalleeName(node.callee);
          if ((fnName === 'malloc' || fnName === 'realloc') && node.args.length > 0) {
            const allocArg = node.args[fnName === 'realloc' ? 1 : 0];
            if (
              allocArg &&
              allocArg.type === 'BinaryExpression' &&
              allocArg.operator === '*'
            ) {
              const hasGuard = Array.from(overflowChecks).some(
                (l) => l < node.line && node.line - l <= 8
              );

              if (!hasGuard) {
                // Check with InvariantChecker for formal bounds
                const checker = new InvariantChecker(context.options || {});
                const formalAudit = checker.auditAst(ast, context.filePath || 'anonymous.c');
                const allocProof = formalAudit.proofs.find(
                  (p) => p.type === 'INTEGER_OVERFLOW' && p.line === node.line
                );

                if (allocProof?.status === VerificationStatus.PROVEN_SAFE) {
                  // Suppressed by SMT mathematical proof
                  return;
                }

                const finding = {
                  ruleId: 'C-SEC-005',
                  title: 'Integer Overflow in Memory Allocation',
                  line: node.line,
                  function: fnName,
                  message: `Multiplication in '${fnName}()' at line ${node.line} without overflow check. If multiplication wraps around, an undersized buffer is allocated, leading to heap overflow. Check against SIZE_MAX before allocation.`,
                  cwe: 'CWE-190',
                  cvss: rule.cvss,
                  owasp: rule.owasp,
                };

                if (allocProof?.counterexample) {
                  finding.formalVerification = {
                    status: 'PROVEN_VULNERABLE',
                    counterexample: allocProof.counterexample,
                    solver: 'QF_LIA',
                  };
                }

                findings.push(finding);
              }
            }
          }
        }
      },
    });

    return findings;
  },
};
