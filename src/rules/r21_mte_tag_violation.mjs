// C-SEC-021: ARMv8.5-A Memory Tagging (MTE) Tag Desynchronization & Untagged Dereference
// CWE-119: Improper Restriction of Operations within the Bounds of a Memory Buffer
// OWASP: A08:2026 - Software and Data Integrity Failures

import { MteAuditor } from '../hardware/index.mjs';

export const rule = {
  id: 'C-SEC-021',
  name: 'ARMv8.5-A Memory Tagging (MTE) Tag Desynchronization & Untagged Dereference',
  cwe: 'CWE-119',
  owasp: 'A08:2026 - Software and Data Integrity Failures',
  cvss: {
    score: 8.2,
    severity: 'HIGH',
    vector: 'CVSS:3.1/AV:L/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H',
  },

  check(ast, context) {
    const auditor = new MteAuditor(context.options || {});
    const result = auditor.auditMteAst(ast, context.filePath || 'anonymous.c', context);

    if (context && typeof context === 'object') {
      if (!context.hardwareResults) context.hardwareResults = [];
      context.hardwareResults.push({ type: 'MTE', ...result.summary });
    }

    return result.findings;
  },
};
