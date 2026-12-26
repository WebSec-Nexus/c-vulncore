// C-SEC-032: Post-Quantum Transition / Quantum-Vulnerable Primitive Deprecation & FIPS 203/204/205 Parameter Violation
// CWE-327: Use of a Broken or Risky Cryptographic Algorithm
// CWE-326: Inadequate Encryption Strength
// OWASP: A02:2026 - Cryptographic Failures

import { PqcMigrationAuditor } from '../pqc/index.mjs';

export const rule = {
  id: 'C-SEC-032',
  name: 'Post-Quantum Transition & FIPS 203/204/205 Parameter Violation',
  cwe: 'CWE-327',
  owasp: 'A02:2026 - Cryptographic Failures',
  cvss: {
    score: 7.5,
    severity: 'HIGH',
    vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N',
  },

  check(ast, context) {
    const auditor = new PqcMigrationAuditor(context.options || {});
    const result = auditor.auditPqcMigrationAst(ast, context.filePath || 'anonymous.c', context);

    if (context && typeof context === 'object') {
      if (!context.pqcResults) context.pqcResults = [];
      context.pqcResults.push({
        type: 'PQC_MIGRATION',
        ...result.summary,
      });
    }

    return result.findings;
  },
};
