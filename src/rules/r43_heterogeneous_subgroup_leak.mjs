// C-SEC-043: Heterogeneous Compute Subgroup Data Remnant Leak
// CWE-200: Exposure of Sensitive Information to an Unauthorized Actor
// CWE-226: Sensitive Information in Resource Not Removed Before Reuse
// OWASP: A01:2026 - Broken Access Control & A02:2026 - Cryptographic Failures

import { SubgroupLeakAuditor } from '../gpu/index.mjs';

export const rule = {
  id: 'C-SEC-043',
  name: 'Heterogeneous Compute Subgroup Data Remnant Leak',
  cwe: 'CWE-200',
  owasp: 'A01:2026 - Broken Access Control',
  cvss: {
    score: 7.9,
    severity: 'HIGH',
    vector: 'CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N',
  },

  check(ast, context) {
    const auditor = new SubgroupLeakAuditor(context.options || {});
    const result = auditor.auditSubgroupLeakAst(ast, context.filePath || 'anonymous.cu', context);

    if (context && typeof context === 'object') {
      if (!context.gpuResults) context.gpuResults = [];
      context.gpuResults.push({
        type: 'SUBGROUP_LEAK',
        ...result.summary,
      });
    }

    return result.findings;
  },
};
