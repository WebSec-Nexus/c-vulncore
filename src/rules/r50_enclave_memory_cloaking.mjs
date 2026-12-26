// C-SEC-050: Confidential Enclave Memory Cloaking Hazard & Page Fault Invariant Violation
// CWE-119: Improper Restriction of Operations within the Bounds of a Memory Buffer
// CWE-668: Exposure of Resource to Wrong Sphere
// CWE-1037: Processor Operation after Speculative Execution / Microarchitectural Hazard
// OWASP: A04:2026 - Insecure Design & A05:2026 - Security Misconfiguration

import { MemoryCloakingAuditor } from '../confidential/index.mjs';

export const rule = {
  id: 'C-SEC-050',
  name: 'Confidential Enclave Memory Cloaking Hazard & Page Fault Invariant Violation',
  cwe: 'CWE-119',
  owasp: 'A04:2026 - Insecure Design',
  cvss: {
    score: 8.8,
    severity: 'HIGH',
    vector: 'CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:H',
  },

  check(ast, context) {
    const auditor = new MemoryCloakingAuditor(context.options || {});
    const result = auditor.auditMemoryCloakingAst(ast, context.filePath || 'anonymous.c', context);

    if (context && typeof context === 'object') {
      if (!context.confidentialResults) context.confidentialResults = [];
      context.confidentialResults.push({
        type: 'MEMORY_CLOAKING',
        ...result.summary,
      });
    }

    return result.findings;
  },
};
