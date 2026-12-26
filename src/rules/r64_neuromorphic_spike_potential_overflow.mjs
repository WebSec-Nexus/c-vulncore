// C-SEC-064: Neuromorphic Spike Integration Potential Overflow Defect
// CWE-190: Integer Overflow or Wraparound
// CWE-682: Incorrect Calculation
// CWE-754: Improper Check for Unusual Conditions
// OWASP: A03:2026 - Injection & Arithmetic Integrity Failures
// Pure Node.js ESM - Zero third-party runtime dependencies

import { SpikePotentialAuditor } from '../neuromorphic/index.mjs';

export const rule = {
  id: 'C-SEC-064',
  name: 'Neuromorphic Spike Integration Potential Overflow Defect',
  cwe: 'CWE-190',
  owasp: 'A03:2026 - Arithmetic Integrity Failures',
  cvss: {
    score: 8.5,
    severity: 'HIGH',
    vector: 'CVSS:3.1/AV:L/AC:L/PR:N/UI:N/S:U/C:N/I:H/A:H',
  },

  check(ast, context) {
    const auditor = new SpikePotentialAuditor(context?.options || {});
    const result = auditor.auditSpikePotentialAst(ast, context?.filePath || 'anonymous.c', context || {});

    if (context && typeof context === 'object') {
      if (!context.neuromorphicResults) context.neuromorphicResults = [];
      context.neuromorphicResults.push({
        type: 'NEUROMORPHIC_SPIKE_POTENTIAL',
        ...result.summary,
      });
    }

    return result.findings;
  },
};
