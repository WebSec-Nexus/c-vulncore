// C-SEC-033: Lattice Cryptography Polynomial NTT Side-Channel & Variable-Time Modular Reduction
// CWE-208: Observable Timing Discrepancy
// CWE-385: Covert Timing Channel
// OWASP: A02:2026 - Cryptographic Failures

import { LatticeNttAuditor } from '../pqc/index.mjs';

export const rule = {
  id: 'C-SEC-033',
  name: 'Lattice Cryptography Polynomial NTT Side-Channel & Variable-Time Modular Reduction',
  cwe: 'CWE-208',
  owasp: 'A02:2026 - Cryptographic Failures',
  cvss: {
    score: 7.4,
    severity: 'HIGH',
    vector: 'CVSS:3.1/AV:L/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N',
  },

  check(ast, context) {
    const auditor = new LatticeNttAuditor(context.options || {});
    const result = auditor.auditLatticeNttAst(ast, context.filePath || 'anonymous.c', context);

    if (context && typeof context === 'object') {
      if (!context.pqcResults) context.pqcResults = [];
      context.pqcResults.push({
        type: 'LATTICE_NTT',
        ...result.summary,
      });
    }

    return result.findings;
  },
};
