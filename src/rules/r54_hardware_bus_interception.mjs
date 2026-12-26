// C-SEC-054: Hardware Root-of-Trust SPI/I3C Bus Unencrypted Transfer & Missing Frame Authentication
// CWE-319: Cleartext Transmission of Sensitive Information
// CWE-345: Insufficient Verification of Data Authenticity
// CWE-294: Authentication Bypass by Capture-replay
// CWE-354: Improper Validation of Integrity Check Value
// OWASP: A02:2026 - Cryptographic Failures & A04:2026 - Insecure Design

import { BusCryptoAuditor } from '../rot/index.mjs';

export const rule = {
  id: 'C-SEC-054',
  name: 'Hardware Root-of-Trust SPI/I3C Bus Unencrypted Transfer & Missing Frame Authentication',
  cwe: 'CWE-319',
  owasp: 'A02:2026 - Cryptographic Failures',
  cvss: {
    score: 9.0,
    severity: 'CRITICAL',
    vector: 'CVSS:3.1/AV:L/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:N',
  },

  check(ast, context) {
    const auditor = new BusCryptoAuditor(context?.options || {});
    const result = auditor.auditBusCryptoAst(ast, context?.filePath || 'anonymous.c', context || {});

    if (context && typeof context === 'object') {
      if (!context.rotResults) context.rotResults = [];
      context.rotResults.push({
        type: 'BUS_CRYPTO',
        ...result.summary,
      });
    }

    return result.findings;
  },
};
