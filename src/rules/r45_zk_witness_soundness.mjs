// C-SEC-045: Prover Witness Soundness Defect & Constraint Desync
// CWE-682: Incorrect Calculation
// CWE-354: Improper Validation of Integrity Check Value
// OWASP: A08:2026 - Software and Data Integrity Failures

import { WitnessSoundnessAuditor } from '../zk/index.mjs';

export const rule = {
  id: 'C-SEC-045',
  name: 'Prover Witness Soundness Defect & Constraint Desync',
  cwe: 'CWE-682',
  owasp: 'A08:2026 - Software and Data Integrity Failures',
  cvss: {
    score: 8.5,
    severity: 'HIGH',
    vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:H/A:N',
  },

  check(ast, context) {
    const auditor = new WitnessSoundnessAuditor(context.options || {});
    const result = auditor.auditWitnessSoundnessAst(ast, context.filePath || 'anonymous.cpp', context);

    if (context && typeof context === 'object') {
      if (!context.zkResults) context.zkResults = [];
      context.zkResults.push({
        type: 'WITNESS_SOUNDNESS',
        ...result.summary,
      });
    }

    return result.findings;
  },
};
