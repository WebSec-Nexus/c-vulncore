// C-SEC-031: Attestation Measurement Divergence & Nonce Replay Vulnerability
// CWE-294: Authentication Bypass by Capture-replay
// CWE-325: Missing Cryptographic Step
// OWASP: A02:2026 - Cryptographic Failures

import { AttestationAuditor } from '../confidential/index.mjs';

export const rule = {
  id: 'C-SEC-031',
  name: 'Attestation Measurement Divergence & Nonce Replay Vulnerability',
  cwe: 'CWE-294',
  owasp: 'A02:2026 - Cryptographic Failures',
  cvss: {
    score: 7.9,
    severity: 'HIGH',
    vector: 'CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N',
  },

  check(ast, context) {
    const auditor = new AttestationAuditor(context.options || {});
    const result = auditor.auditAttestationAst(ast, context.filePath || 'anonymous.c', context);

    if (context && typeof context === 'object') {
      if (!context.confidentialResults) context.confidentialResults = [];
      context.confidentialResults.push({
        type: 'ATTESTATION',
        ...result.summary,
      });
    }

    return result.findings;
  },
};
