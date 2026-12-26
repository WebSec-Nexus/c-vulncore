// C-SEC-058: CXL Coherent Memory Cache Invalidation Bypass & Directory State Leak
// CWE-662: Improper Synchronization (Coherent Memory Race Hazard)
// CWE-119: Improper Restriction of Operations within the Bounds of a Memory Buffer
// CWE-400: Uncontrolled Resource Consumption (Cache Pollution & SMM/DRAM Eviction)
// OWASP: A04:2026 - Insecure Design & A01:2026 - Broken Access Control

import { CxlCoherentCacheAuditor } from '../cxl/index.mjs';

export const rule = {
  id: 'C-SEC-058',
  name: 'CXL Coherent Memory Cache Invalidation Bypass & Directory State Leak',
  cwe: 'CWE-662',
  owasp: 'A04:2026 - Insecure Design',
  cvss: {
    score: 9.1,
    severity: 'CRITICAL',
    vector: 'CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:H',
  },

  check(ast, context) {
    const auditor = new CxlCoherentCacheAuditor(context?.options || {});
    const result = auditor.auditCoherentCacheAst(ast, context?.filePath || 'anonymous.c', context || {});

    if (context && typeof context === 'object') {
      if (!context.cxlResults) context.cxlResults = [];
      context.cxlResults.push({
        type: 'CXL_CACHE_INVALIDATION',
        ...result.summary,
      });
    }

    return result.findings;
  },
};
