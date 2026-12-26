// C-SEC-019: Formal Verification Array Bounds Violation
// CWE-129: Improper Validation of Array Index
// OWASP: A08:2026 - Software and Data Integrity Failures

import { InvariantChecker, VerificationStatus } from '../formal/index.mjs';

export const rule = {
  id: 'C-SEC-019',
  name: 'Formal Array Bounds Violation',
  cwe: 'CWE-129',
  owasp: 'A08:2026 - Software and Data Integrity Failures',
  cvss: {
    score: 8.8,
    severity: 'HIGH',
    vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H',
  },

  check(ast, context) {
    const checker = new InvariantChecker(context.options || {});
    const formalResult = checker.auditAst(ast, context.filePath || 'anonymous.c');

    // Attach formal verification proofs to context for reporters if present
    if (context && typeof context === 'object') {
      if (!context.formalProofs) context.formalProofs = [];
      context.formalProofs.push(...formalResult.proofs);
    }

    return formalResult.findings;
  },
};
