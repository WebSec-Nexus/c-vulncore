// C-SEC-022: CHERI Capability Bounds Violation & Provenance Tag Stripping
// CWE-682: Incorrect Calculation
// CWE-704: Incorrect Type Conversion or Cast
// OWASP: A08:2026 - Software and Data Integrity Failures

import { CheriAuditor } from '../hardware/index.mjs';

export const rule = {
  id: 'C-SEC-022',
  name: 'CHERI Capability Bounds Violation & Provenance Tag Stripping',
  cwe: 'CWE-682',
  owasp: 'A08:2026 - Software and Data Integrity Failures',
  cvss: {
    score: 8.4,
    severity: 'HIGH',
    vector: 'CVSS:3.1/AV:L/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H',
  },

  check(ast, context) {
    const auditor = new CheriAuditor(context.options || {});
    const result = auditor.auditCheriAst(ast, context.filePath || 'anonymous.c', context);

    if (context && typeof context === 'object') {
      if (!context.hardwareResults) context.hardwareResults = [];
      context.hardwareResults.push({ type: 'CHERI', ...result.summary });
    }

    return result.findings;
  },
};
