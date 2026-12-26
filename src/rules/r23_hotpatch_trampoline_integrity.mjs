// C-SEC-023: Hotpatch Trampoline & Binary Rewriting Invariant Violation
// CWE-682: Incorrect Calculation / CWE-119: Improper Restriction of Operations
// OWASP: A08:2026 - Software and Data Integrity Failures

import { PatchAuditor } from '../patch/index.mjs';

export const rule = {
  id: 'C-SEC-023',
  name: 'Hotpatch Trampoline & Binary Rewriting Invariant Violation',
  cwe: 'CWE-682',
  owasp: 'A08:2026 - Software and Data Integrity Failures',
  cvss: {
    score: 7.8,
    severity: 'HIGH',
    vector: 'CVSS:3.1/AV:L/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N',
  },

  check(ast, context) {
    const auditor = new PatchAuditor(context.options || {});
    const result = auditor.auditAst(ast, context.filePath || 'anonymous.c', context);

    if (context && typeof context === 'object') {
      if (!context.patchResults) context.patchResults = [];
      context.patchResults.push(result.summary);
    }

    return result.findings;
  },
};
