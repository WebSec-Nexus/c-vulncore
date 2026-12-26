// C-SEC-037: Photonic Entropy Source Predictability & Continuous Health Testing
// CWE-338: Use of Cryptographically Weak Pseudo-Random Number Generator (PRNG)
// CWE-330: Use of Insufficiently Random Values
// CWE-1241: Use of Predictable Algorithm in Random Number Generator
// OWASP: A02:2026 - Cryptographic Failures & A04:2026 - Insecure Design

import { PhotonicEntropyAuditor } from '../qkd/index.mjs';

export const rule = {
  id: 'C-SEC-037',
  name: 'Photonic Entropy Source Predictability & Continuous Health Testing',
  cwe: 'CWE-338',
  owasp: 'A02:2026 - Cryptographic Failures',
  cvss: {
    score: 8.1,
    severity: 'HIGH',
    vector: 'CVSS:3.1/AV:L/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N',
  },

  check(ast, context) {
    const auditor = new PhotonicEntropyAuditor(context.options || {});
    const result = auditor.auditPhotonicEntropyAst(ast, context.filePath || 'anonymous.c', context);

    if (context && typeof context === 'object') {
      if (!context.qkdResults) context.qkdResults = [];
      context.qkdResults.push({
        type: 'PHOTONIC_ENTROPY',
        ...result.summary,
      });
    }

    return result.findings;
  },
};
