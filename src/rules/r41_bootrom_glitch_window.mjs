// C-SEC-041: Bootrom Glitch Window Exposure
// CWE-1256: Basics of Physical Fault Injection
// CWE-670: Always-Incorrect Control Flow Implementation
// CWE-208: Observable Timing Discrepancy
// OWASP: A02:2026 - Cryptographic Failures & A08:2026 - Software and Data Integrity Failures

import { BootromGlitchAuditor } from '../microcode/index.mjs';

export const rule = {
  id: 'C-SEC-041',
  name: 'Bootrom Glitch Window Exposure',
  cwe: 'CWE-1256',
  owasp: 'A02:2026 - Cryptographic Failures',
  cvss: {
    score: 8.6,
    severity: 'HIGH',
    vector: 'CVSS:3.1/AV:P/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H',
  },

  check(ast, context) {
    const auditor = new BootromGlitchAuditor(context.options || {});
    const result = auditor.auditBootromGlitchAst(ast, context.filePath || 'anonymous.c', context);

    if (context && typeof context === 'object') {
      if (!context.microcodeResults) context.microcodeResults = [];
      context.microcodeResults.push({
        type: 'BOOTROM_GLITCH',
        ...result.summary,
      });
    }

    return result.findings;
  },
};
