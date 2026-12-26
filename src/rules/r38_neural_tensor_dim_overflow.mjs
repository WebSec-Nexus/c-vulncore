// C-SEC-038: Neural Weight Tensor Dimension Integer Overflow
// CWE-190: Integer Overflow or Wraparound
// CWE-789: Memory Allocation with Excessive Size Value
// CWE-125: Out-of-bounds Read
// OWASP: A08:2026 - Software and Data Integrity Failures

import { TensorDimensionAuditor } from '../neural/index.mjs';

export const rule = {
  id: 'C-SEC-038',
  name: 'Neural Weight Tensor Dimension Integer Overflow',
  cwe: 'CWE-190',
  owasp: 'A08:2026 - Software and Data Integrity Failures',
  cvss: {
    score: 8.8,
    severity: 'HIGH',
    vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H',
  },

  check(ast, context) {
    const auditor = new TensorDimensionAuditor(context.options || {});
    const result = auditor.auditTensorDimensionsAst(ast, context.filePath || 'anonymous.c', context);

    if (context && typeof context === 'object') {
      if (!context.neuralResults) context.neuralResults = [];
      context.neuralResults.push({
        type: 'NEURAL_TENSOR_DIM',
        ...result.summary,
      });
    }

    return result.findings;
  },
};
