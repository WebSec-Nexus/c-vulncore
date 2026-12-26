// C-SEC-057: Stateful Signature State Persistence Non-Atomic Flush Race Hazard & Rollback Vulnerability
// CWE-362: Concurrent Execution using Shared Resource with Improper Synchronization (Race Condition)
// CWE-667: Improper Locking
// CWE-367: Time-of-check Time-of-use (TOCTOU) Race Condition
// CWE-354: Improper Validation of Integrity Check Value
// OWASP: A04:2026 - Insecure Design & A02:2026 - Cryptographic Failures

import { StatePersistenceAuditor } from '../shs/index.mjs';

export const rule = {
  id: 'C-SEC-057',
  name: 'Stateful Signature State Persistence Non-Atomic Flush Race Hazard & Rollback Vulnerability',
  cwe: 'CWE-362',
  owasp: 'A04:2026 - Insecure Design',
  cvss: {
    score: 8.5,
    severity: 'HIGH',
    vector: 'CVSS:3.1/AV:L/AC:H/PR:L/UI:N/S:C/C:H/I:H/A:N',
  },

  check(ast, context) {
    const auditor = new StatePersistenceAuditor(context?.options || {});
    const result = auditor.auditStatePersistenceAst(ast, context?.filePath || 'anonymous.c', context || {});

    if (context && typeof context === 'object') {
      if (!context.shsResults) context.shsResults = [];
      context.shsResults.push({
        type: 'STATE_PERSISTENCE',
        ...result.summary,
      });
    }

    return result.findings;
  },
};
