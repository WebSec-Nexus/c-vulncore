// C-SEC-025: Speculative Store Bypass & Cache Timing Side-Channel
// CWE-1037: Processor Speculative Execution Vulnerability / CWE-208: Observable Timing Discrepancy
// OWASP: A02:2026 - Cryptographic Failures

import { CacheTimingAuditor } from '../speculation/index.mjs';

export const rule = {
  id: 'C-SEC-025',
  name: 'Speculative Store Bypass & Cache Timing Side-Channel',
  cwe: 'CWE-1037',
  owasp: 'A02:2026 - Cryptographic Failures',
  cvss: {
    score: 6.8,
    severity: 'MEDIUM',
    vector: 'CVSS:3.1/AV:L/AC:H/PR:L/UI:N/S:C/C:H/I:N/A:N',
  },

  check(ast, context) {
    const auditor = new CacheTimingAuditor(context.options || {});
    const result = auditor.auditCacheTimingAst(ast, context.filePath || 'anonymous.c', context);

    if (context && typeof context === 'object') {
      if (!context.speculationResults) context.speculationResults = [];
      context.speculationResults.push({ type: 'CACHE_TIMING', ...result.summary });
    }

    return result.findings;
  },
};
