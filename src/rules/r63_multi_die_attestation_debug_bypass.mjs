// C-SEC-063: Multi-Die DICE Attestation Chain & Debug Unlock Bypass
// CWE-287: Improper Authentication
// CWE-1274: Improper Access Control for Hardware Debug Interface
// CWE-1279: Cryptographic Operations are not Resistant to Physical/Side-Channel Attacks
// OWASP: A07:2026 - Identification and Authentication Failures & A01:2026 - Broken Access Control

import { DieAttestationAuditor } from '../ucie/index.mjs';

export const rule = {
  id: 'C-SEC-063',
  name: 'Multi-Die DICE Attestation Chain & Debug Unlock Bypass',
  cwe: 'CWE-287',
  owasp: 'A07:2026 - Identification and Authentication Failures',
  cvss: {
    score: 9.0,
    severity: 'CRITICAL',
    vector: 'CVSS:3.1/AV:L/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H',
  },

  check(ast, context) {
    const auditor = new DieAttestationAuditor(context?.options || {});
    const result = auditor.auditDieAttestationAst(ast, context?.filePath || 'anonymous.c', context || {});

    if (context && typeof context === 'object') {
      if (!context.ucieResults) context.ucieResults = [];
      context.ucieResults.push({
        type: 'UCIE_DIE_ATTESTATION',
        ...result.summary,
      });
    }

    return result.findings;
  },
};
