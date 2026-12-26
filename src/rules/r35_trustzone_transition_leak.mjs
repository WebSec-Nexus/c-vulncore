// C-SEC-035: TrustZone World Transition State Desynchronization & Register Leakage
// CWE-862: Missing Authorization
// CWE-200: Exposure of Sensitive Information to an Unauthorized Actor
// CWE-667: Improper Locking (World State Desynchronization)
// OWASP: A05:2026 - Security Misconfiguration & A04:2026 - Insecure Design

import { TrustzoneTransitionAuditor } from '../enclave/index.mjs';

export const rule = {
  id: 'C-SEC-035',
  name: 'TrustZone World Transition State Desynchronization & Register Leakage',
  cwe: 'CWE-862',
  owasp: 'A05:2026 - Security Misconfiguration',
  cvss: {
    score: 8.2,
    severity: 'HIGH',
    vector: 'CVSS:3.1/AV:L/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:N',
  },

  check(ast, context) {
    const auditor = new TrustzoneTransitionAuditor(context.options || {});
    const result = auditor.auditTrustzoneTransitionAst(ast, context.filePath || 'anonymous.c', context);

    if (context && typeof context === 'object') {
      if (!context.enclaveResults) context.enclaveResults = [];
      context.enclaveResults.push({
        type: 'TRUSTZONE_TRANSITION',
        ...result.summary,
      });
    }

    return result.findings;
  },
};
