// C-SEC-042: GPU Shared Memory Workgroup Bounds Violation & Race Hazard
// CWE-125: Out-of-bounds Read
// CWE-119: Improper Restriction of Operations within the Bounds of a Memory Buffer
// CWE-362: Concurrent Execution using Shared Resource with Improper Synchronization (Race Condition)
// OWASP: A08:2026 - Software and Data Integrity Failures

import { GpuBoundsAuditor } from '../gpu/index.mjs';

export const rule = {
  id: 'C-SEC-042',
  name: 'GPU Shared Memory Workgroup Bounds Violation & Race Hazard',
  cwe: 'CWE-125',
  owasp: 'A08:2026 - Software and Data Integrity Failures',
  cvss: {
    score: 8.6,
    severity: 'HIGH',
    vector: 'CVSS:3.1/AV:L/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H',
  },

  check(ast, context) {
    const auditor = new GpuBoundsAuditor(context.options || {});
    const result = auditor.auditGpuBoundsAst(ast, context.filePath || 'anonymous.cu', context);

    if (context && typeof context === 'object') {
      if (!context.gpuResults) context.gpuResults = [];
      context.gpuResults.push({
        type: 'GPU_BOUNDS',
        ...result.summary,
      });
    }

    return result.findings;
  },
};
