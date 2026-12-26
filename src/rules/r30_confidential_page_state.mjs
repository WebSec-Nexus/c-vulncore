// C-SEC-030: Confidential VM Unvalidated Page State & Enclave Boundary Escape
// CWE-119: Improper Restriction of Operations within the Bounds of a Memory Buffer
// CWE-668: Exposure of Resource to Wrong Sphere
// OWASP: A04:2026 - Insecure Design & A05:2026 - Security Misconfiguration

import { PageStateAuditor } from '../confidential/index.mjs';

export const rule = {
  id: 'C-SEC-030',
  name: 'Confidential VM Unvalidated Page State & Enclave Boundary Escape',
  cwe: 'CWE-119',
  owasp: 'A04:2026 - Insecure Design',
  cvss: {
    score: 8.8,
    severity: 'HIGH',
    vector: 'CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:H',
  },

  check(ast, context) {
    const auditor = new PageStateAuditor(context.options || {});
    const result = auditor.auditPageStateAst(ast, context.filePath || 'anonymous.c', context);

    if (context && typeof context === 'object') {
      if (!context.confidentialResults) context.confidentialResults = [];
      context.confidentialResults.push({
        type: 'PAGE_STATE',
        ...result.summary,
      });
    }

    return result.findings;
  },
};
