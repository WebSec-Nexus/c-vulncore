// C-SEC-049: Privacy Amplification Toeplitz Matrix Defect & Unpurged Entropy
// CWE-338: Use of Cryptographically Weak Pseudo-Random Number Generator
// CWE-226: Sensitive Information in Resource Not Cleared Before Reuse
// CWE-327: Use of a Broken or Risky Cryptographic Algorithm
// CWE-326: Inadequate Encryption Strength
// OWASP: A02:2026 - Cryptographic Failures & A04:2026 - Insecure Design

import { PrivacyAmplificationAuditor } from '../qkd/index.mjs';

export const rule = {
  id: 'C-SEC-049',
  name: 'Privacy Amplification Toeplitz Matrix Defect & Unpurged Entropy',
  cwe: 'CWE-338',
  owasp: 'A02:2026 - Cryptographic Failures',
  cvss: {
    score: 9.1,
    severity: 'CRITICAL',
    vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:N',
  },

  check(ast, context) {
    const auditor = new PrivacyAmplificationAuditor(context.options || {});
    const result = auditor.auditPrivacyAmplificationAst(ast, context.filePath || 'anonymous.c', context);

    if (context && typeof context === 'object') {
      if (!context.qkdResults) context.qkdResults = [];
      context.qkdResults.push({
        type: 'PRIVACY_AMPLIFICATION',
        ...result.summary,
      });
    }

    return result.findings;
  },
};
