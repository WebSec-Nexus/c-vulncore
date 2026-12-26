// C-SEC-024: Speculative Bounds Check Bypass (Spectre-v1)
// CWE-1037: Processor Speculative Execution Vulnerability / CWE-200: Information Exposure
// OWASP: A08:2026 - Software and Data Integrity Failures

import { SpectreV1Auditor } from '../speculation/index.mjs';

export const rule = {
  id: 'C-SEC-024',
  name: 'Speculative Bounds Check Bypass (Spectre-v1)',
  cwe: 'CWE-1037',
  owasp: 'A08:2026 - Software and Data Integrity Failures',
  cvss: {
    score: 7.5,
    severity: 'HIGH',
    vector: 'CVSS:3.1/AV:L/AC:H/PR:L/UI:N/S:C/C:H/I:N/A:N',
  },

  check(ast, context) {
    const auditor = new SpectreV1Auditor(context.options || {});
    const result = auditor.auditSpectreV1Ast(ast, context.filePath || 'anonymous.c', context);

    if (context && typeof context === 'object') {
      if (!context.speculationResults) context.speculationResults = [];
      context.speculationResults.push({ type: 'SPECTRE_V1', ...result.summary });
    }

    return result.findings;
  },
};
