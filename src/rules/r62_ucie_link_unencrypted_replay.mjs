// C-SEC-062: UCIe Chiplet Link Unencrypted Aperture & Replay Defect
// CWE-319: Cleartext Transmission of Sensitive Information
// CWE-294: Authentication Bypass by Capture-replay
// CWE-326: Inadequate Encryption Strength
// OWASP: A02:2026 - Cryptographic Failures & A04:2026 - Insecure Design

import { UcieLinkEncryptionAuditor } from '../ucie/index.mjs';

export const rule = {
  id: 'C-SEC-062',
  name: 'UCIe Chiplet Link Unencrypted Aperture & Replay Defect',
  cwe: 'CWE-319',
  owasp: 'A02:2026 - Cryptographic Failures',
  cvss: {
    score: 8.8,
    severity: 'HIGH',
    vector: 'CVSS:3.1/AV:L/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:N',
  },

  check(ast, context) {
    const auditor = new UcieLinkEncryptionAuditor(context?.options || {});
    const result = auditor.auditLinkEncryptionAst(ast, context?.filePath || 'anonymous.c', context || {});

    if (context && typeof context === 'object') {
      if (!context.ucieResults) context.ucieResults = [];
      context.ucieResults.push({
        type: 'UCIE_LINK_ENCRYPTION',
        ...result.summary,
      });
    }

    return result.findings;
  },
};
