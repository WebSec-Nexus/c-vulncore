// C-SEC-044: ZK Under-Constrained Polynomial Gate Vulnerability
// CWE-682: Incorrect Calculation
// CWE-369: Divide By Zero
// CWE-119: Improper Restriction of Operations within the Bounds of a Memory Buffer
// OWASP: A08:2026 - Software and Data Integrity Failures

import { ZkConstraintAuditor } from '../zk/index.mjs';

export const rule = {
  id: 'C-SEC-044',
  name: 'ZK Under-Constrained Polynomial Gate Vulnerability',
  cwe: 'CWE-682',
  owasp: 'A08:2026 - Software and Data Integrity Failures',
  cvss: {
    score: 8.8,
    severity: 'HIGH',
    vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N',
  },

  check(ast, context) {
    const auditor = new ZkConstraintAuditor(context.options || {});
    const result = auditor.auditZkConstraintAst(ast, context.filePath || 'anonymous.cpp', context);

    if (context && typeof context === 'object') {
      if (!context.zkResults) context.zkResults = [];
      context.zkResults.push({
        type: 'ZK_CONSTRAINT',
        ...result.summary,
      });
    }

    return result.findings;
  },
};
