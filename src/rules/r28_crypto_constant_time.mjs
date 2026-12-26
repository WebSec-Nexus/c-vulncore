// C-SEC-028: Cryptographic Non-Constant-Time Secret Flow & Timing Leak
// CWE-208: Observable Timing Discrepancy / CWE-385: Covert Timing Channel
// OWASP: A02:2026 - Cryptographic Failures

import { ConstantTimeAuditor } from '../crypto/index.mjs';

export const rule = {
  id: 'C-SEC-028',
  name: 'Cryptographic Non-Constant-Time Secret Flow & Timing Leak',
  cwe: 'CWE-208',
  owasp: 'A02:2026 - Cryptographic Failures',
  cvss: {
    score: 7.4,
    severity: 'HIGH',
    vector: 'CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N',
  },

  check(ast, context) {
    const auditor = new ConstantTimeAuditor(context.options || {});
    const result = auditor.auditConstantTimeAst(ast, context.filePath || 'anonymous.c', context);

    if (context && typeof context === 'object') {
      if (!context.cryptoResults) context.cryptoResults = [];
      context.cryptoResults.push({ type: 'CONSTANT_TIME', ...result.summary });
    }

    return result.findings;
  },
};
