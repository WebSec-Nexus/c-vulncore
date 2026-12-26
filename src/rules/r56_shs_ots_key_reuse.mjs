// C-SEC-056: Stateful Hash-Based Signature One-Time Key Reuse, Counter Exhaustion & Parameter Mismatch
// CWE-326: Inadequate Encryption Strength (Catastrophic OTS Key Reuse)
// CWE-294: Authentication Bypass by Capture-replay
// CWE-1188: Insecure Default Initialization of Resource
// CWE-754: Improper Check for Unusual or Exceptional Conditions
// OWASP: A02:2026 - Cryptographic Failures & A04:2026 - Insecure Design

import { OtsKeyReuseAuditor } from '../shs/index.mjs';

export const rule = {
  id: 'C-SEC-056',
  name: 'Stateful Hash-Based Signature One-Time Key Reuse, Counter Exhaustion & Parameter Mismatch',
  cwe: 'CWE-326',
  owasp: 'A02:2026 - Cryptographic Failures',
  cvss: {
    score: 9.8,
    severity: 'CRITICAL',
    vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H',
  },

  check(ast, context) {
    const auditor = new OtsKeyReuseAuditor(context?.options || {});
    const result = auditor.auditOtsReuseAst(ast, context?.filePath || 'anonymous.c', context || {});

    if (context && typeof context === 'object') {
      if (!context.shsResults) context.shsResults = [];
      context.shsResults.push({
        type: 'OTS_KEY_REUSE',
        ...result.summary,
      });
    }

    return result.findings;
  },
};
