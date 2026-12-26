// C-SEC-053: Tensor Execution Non-Interference Failure & Workspace Aliasing Defect
// CWE-862: Missing Authorization
// CWE-668: Exposure of Resource to Wrong Sphere
// CWE-200: Exposure of Sensitive Information to an Unauthorized Actor
// OWASP: A01:2026 - Broken Access Control & A05:2026 - Security Misconfiguration

import { TensorSandboxAuditor } from '../neural/index.mjs';

export const rule = {
  id: 'C-SEC-053',
  name: 'Tensor Execution Non-Interference Failure & Workspace Aliasing Defect',
  cwe: 'CWE-862',
  owasp: 'A01:2026 - Broken Access Control',
  cvss: {
    score: 8.9,
    severity: 'HIGH',
    vector: 'CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:N',
  },

  check(ast, context) {
    const auditor = new TensorSandboxAuditor(context.options || {});
    const result = auditor.auditTensorSandboxAst(ast, context.filePath || 'anonymous.c', context);

    if (context && typeof context === 'object') {
      if (!context.neuralResults) context.neuralResults = [];
      context.neuralResults.push({
        type: 'TENSOR_NON_INTERFERENCE',
        ...result.summary,
      });
    }

    return result.findings;
  },
};
