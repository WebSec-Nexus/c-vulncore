// C-SEC-036: QKD Sifting Protocol & QBER Threshold Bypass
// CWE-754: Improper Check for Unusual or Exceptional Conditions
// CWE-327: Use of a Broken or Risky Cryptographic Algorithm
// CWE-345: Insufficient Verification of Data Authenticity
// OWASP: A02:2026 - Cryptographic Failures & A04:2026 - Insecure Design

import { QkdProtocolAuditor } from '../qkd/index.mjs';

export const rule = {
  id: 'C-SEC-036',
  name: 'QKD Sifting Protocol & QBER Threshold Bypass',
  cwe: 'CWE-754',
  owasp: 'A02:2026 - Cryptographic Failures',
  cvss: {
    score: 8.5,
    severity: 'HIGH',
    vector: 'CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:C/C:H/I:H/A:N',
  },

  check(ast, context) {
    const auditor = new QkdProtocolAuditor(context.options || {});
    const result = auditor.auditQkdProtocolAst(ast, context.filePath || 'anonymous.c', context);

    if (context && typeof context === 'object') {
      if (!context.qkdResults) context.qkdResults = [];
      context.qkdResults.push({
        type: 'QKD_PROTOCOL',
        ...result.summary,
      });
    }

    return result.findings;
  },
};
