// C-SEC-052: Neural Kernel Formal Bound Invariant Violation & Unbounded Stride Hazard
// CWE-129: Improper Validation of Array Index
// CWE-119: Improper Restriction of Operations within the Bounds of a Memory Buffer
// CWE-190: Integer Overflow or Wraparound
// OWASP: A08:2026 - Software and Data Integrity Failures

import { NeuralKernelAuditor } from '../neural/index.mjs';

export const rule = {
  id: 'C-SEC-052',
  name: 'Neural Kernel Formal Bound Invariant Violation & Unbounded Stride Hazard',
  cwe: 'CWE-129',
  owasp: 'A08:2026 - Software and Data Integrity Failures',
  cvss: {
    score: 8.6,
    severity: 'HIGH',
    vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H',
  },

  check(ast, context) {
    const auditor = new NeuralKernelAuditor(context.options || {});
    const result = auditor.auditNeuralKernelAst(ast, context.filePath || 'anonymous.c', context);

    if (context && typeof context === 'object') {
      if (!context.neuralResults) context.neuralResults = [];
      context.neuralResults.push({
        type: 'NEURAL_KERNEL_BOUNDS',
        ...result.summary,
      });
    }

    return result.findings;
  },
};
