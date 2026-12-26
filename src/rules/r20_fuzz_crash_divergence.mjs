// C-SEC-020: Differential Fuzzing Sanitizer Crash & Runtime Memory Divergence
// CWE-754: Improper Check for Unusual or Exceptional Conditions
// OWASP: A08:2026 - Software and Data Integrity Failures

import { DifferentialFuzzer } from '../fuzz/index.mjs';

export const rule = {
  id: 'C-SEC-020',
  name: 'Differential Fuzzing Sanitizer Crash & Runtime Memory Divergence',
  cwe: 'CWE-754',
  owasp: 'A08:2026 - Software and Data Integrity Failures',
  cvss: {
    score: 8.5,
    severity: 'HIGH',
    vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:L',
  },

  check(ast, context) {
    const fuzzer = new DifferentialFuzzer(context.options || {});
    const fuzzResult = fuzzer.auditAst(ast, context.filePath || 'anonymous.c', context);

    if (context && typeof context === 'object') {
      if (!context.fuzzResults) context.fuzzResults = [];
      context.fuzzResults.push(fuzzResult);
    }

    return fuzzResult.findings;
  },
};
