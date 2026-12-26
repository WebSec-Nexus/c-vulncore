// C-SEC-029: Fault Injection Glitch Susceptibility & Unhardened Decision Flow
// CWE-1256: Improper Restriction of Software Interfaces to Hardware Features
// CWE-693: Protection Mechanism Failure / CWE-1384: Handling of Extreme Physical Conditions
// OWASP: A02:2026 - Cryptographic Failures & A08:2026 - Software and Data Integrity Failures

import { FaultInjectionAuditor } from '../crypto/index.mjs';

export const rule = {
  id: 'C-SEC-029',
  name: 'Fault Injection Glitch Susceptibility & Unhardened Decision Flow',
  cwe: 'CWE-1256',
  owasp: 'A02:2026 - Cryptographic Failures',
  cvss: {
    score: 7.1,
    severity: 'HIGH',
    vector: 'CVSS:3.1/AV:P/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:N',
  },

  check(ast, context) {
    const auditor = new FaultInjectionAuditor(context.options || {});
    const result = auditor.auditFaultInjectionAst(ast, context.filePath || 'anonymous.c', context);

    if (context && typeof context === 'object') {
      if (!context.cryptoResults) context.cryptoResults = [];
      context.cryptoResults.push({
        type: 'FAULT_INJECTION',
        ...result.summary,
        dfaSimulation: result.dfaSimulation,
      });
    }

    return result.findings;
  },
};
