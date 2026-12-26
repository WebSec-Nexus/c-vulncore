// C-SEC-040: Transient Microcode Fault Injection Susceptibility
// CWE-1256: Basics of Physical Fault Injection
// CWE-1037: Processor Operation after Soft Reset or Fault
// OWASP: A02:2026 - Cryptographic Failures & A08:2026 - Software and Data Integrity Failures

import { MicrocodeFuzzer } from '../microcode/index.mjs';

export const rule = {
  id: 'C-SEC-040',
  name: 'Transient Microcode Fault Injection Susceptibility',
  cwe: 'CWE-1256',
  owasp: 'A02:2026 - Cryptographic Failures',
  cvss: {
    score: 8.2,
    severity: 'HIGH',
    vector: 'CVSS:3.1/AV:L/AC:H/PR:N/UI:N/S:C/C:H/I:H/A:N',
  },

  check(ast, context) {
    const fuzzer = new MicrocodeFuzzer(context.options || {});
    const result = fuzzer.auditMicrocodeGadgetsAst(ast, context.filePath || 'anonymous.c', context);

    if (context && typeof context === 'object') {
      if (!context.microcodeResults) context.microcodeResults = [];
      context.microcodeResults.push({
        type: 'MICROCODE_FAULT',
        ...result.summary,
      });
    }

    return result.findings;
  },
};
