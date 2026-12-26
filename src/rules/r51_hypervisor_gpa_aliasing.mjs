// C-SEC-051: Hypervisor GPA Aliasing Defect & Confidential Page Size Desync
// CWE-682: Incorrect Calculation
// CWE-434: Unrestricted Upload of File with Dangerous Type (Resource Mapping)
// CWE-125: Out-of-bounds Read
// OWASP: A04:2026 - Insecure Design

import { GpaAliasingAuditor } from '../confidential/index.mjs';

export const rule = {
  id: 'C-SEC-051',
  name: 'Hypervisor GPA Aliasing Defect & Confidential Page Size Desync',
  cwe: 'CWE-682',
  owasp: 'A04:2026 - Insecure Design',
  cvss: {
    score: 8.4,
    severity: 'HIGH',
    vector: 'CVSS:3.1/AV:L/AC:H/PR:L/UI:N/S:C/C:H/I:H/A:H',
  },

  check(ast, context) {
    const auditor = new GpaAliasingAuditor(context.options || {});
    const result = auditor.auditGpaAliasingAst(ast, context.filePath || 'anonymous.c', context);

    if (context && typeof context === 'object') {
      if (!context.confidentialResults) context.confidentialResults = [];
      context.confidentialResults.push({
        type: 'GPA_ALIASING',
        ...result.summary,
      });
    }

    return result.findings;
  },
};
