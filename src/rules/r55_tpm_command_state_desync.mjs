// C-SEC-055: TPM 2.0 Command State Desynchronization, Unverified Policy Authorize & Handle Leak
// CWE-294: Authentication Bypass by Capture-replay
// CWE-345: Insufficient Verification of Data Authenticity
// CWE-862: Missing Authorization
// CWE-401: Missing Release of Memory after Effective Lifetime
// OWASP: A04:2026 - Insecure Design & A02:2026 - Cryptographic Failures

import { TpmStateAuditor } from '../rot/index.mjs';

export const rule = {
  id: 'C-SEC-055',
  name: 'TPM 2.0 Command State Desynchronization, Unverified Policy Authorize & Handle Leak',
  cwe: 'CWE-345',
  owasp: 'A04:2026 - Insecure Design',
  cvss: {
    score: 8.8,
    severity: 'HIGH',
    vector: 'CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:H',
  },

  check(ast, context) {
    const auditor = new TpmStateAuditor(context?.options || {});
    const result = auditor.auditTpmStateAst(ast, context?.filePath || 'anonymous.c', context || {});

    if (context && typeof context === 'object') {
      if (!context.rotResults) context.rotResults = [];
      context.rotResults.push({
        type: 'TPM_STATE',
        ...result.summary,
      });
    }

    return result.findings;
  },
};
