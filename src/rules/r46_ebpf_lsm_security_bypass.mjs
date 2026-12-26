// C-SEC-046: eBPF LSM Security Hook Bypass & Unsanitized Return Code
// CWE-862: Missing Authorization
// CWE-285: Improper Authorization
// CWE-670: Always-Incorrect Control Flow Implementation
// OWASP: A01:2026 - Broken Access Control

import { EbpfLsmAuditor } from '../ebpf/index.mjs';

export const rule = {
  id: 'C-SEC-046',
  name: 'eBPF LSM Security Hook Bypass & Unsanitized Return Code',
  cwe: 'CWE-862',
  owasp: 'A01:2026 - Broken Access Control',
  cvss: {
    score: 8.7,
    severity: 'HIGH',
    vector: 'CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:N',
  },

  check(ast, context) {
    const auditor = new EbpfLsmAuditor(context.options || {});
    const result = auditor.auditLsmAst(ast, context.filePath || 'anonymous.c', context);

    if (context && typeof context === 'object') {
      if (!context.ebpfResults) context.ebpfResults = [];
      context.ebpfResults.push({
        type: 'LSM',
        ...result.summary,
      });
    }

    return result.findings;
  },
};
