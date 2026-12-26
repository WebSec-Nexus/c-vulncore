// C-SEC-048: QKD Information Reconciliation Leakage & Syndrome Defect
// CWE-200: Information Exposure
// CWE-327: Use of a Broken or Risky Cryptographic Algorithm
// CWE-190: Integer Overflow or Wraparound
// CWE-208: Observable Timing Discrepancy
// OWASP: A02:2026 - Cryptographic Failures & A04:2026 - Insecure Design

import { QkdReconciliationAuditor } from '../qkd/index.mjs';

export const rule = {
  id: 'C-SEC-048',
  name: 'QKD Information Reconciliation Leakage & Syndrome Defect',
  cwe: 'CWE-200',
  owasp: 'A02:2026 - Cryptographic Failures',
  cvss: {
    score: 8.8,
    severity: 'HIGH',
    vector: 'CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:C/C:H/I:H/A:N',
  },

  check(ast, context) {
    const auditor = new QkdReconciliationAuditor(context.options || {});
    const result = auditor.auditReconciliationAst(ast, context.filePath || 'anonymous.c', context);

    if (context && typeof context === 'object') {
      if (!context.qkdResults) context.qkdResults = [];
      context.qkdResults.push({
        type: 'RECONCILIATION',
        ...result.summary,
      });
    }

    return result.findings;
  },
};
