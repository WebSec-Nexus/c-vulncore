// C-SEC-027: eBPF JIT Privilege Boundary & Speculative Constant Blinding Omission
// CWE-862: Missing Authorization / CWE-200: Information Exposure
// OWASP: A01:2026 - Broken Access Control

import { EbpfJitAuditor } from '../ebpf/index.mjs';

export const rule = {
  id: 'C-SEC-027',
  name: 'eBPF JIT Privilege Boundary & Speculative Constant Blinding Omission',
  cwe: 'CWE-862',
  owasp: 'A01:2026 - Broken Access Control',
  cvss: {
    score: 7.8,
    severity: 'HIGH',
    vector: 'CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:C/C:H/I:N/A:N',
  },

  check(ast, context) {
    const auditor = new EbpfJitAuditor(context.options || {});
    const result = auditor.auditAst(ast, context.filePath || 'anonymous.c', context);

    if (context && typeof context === 'object') {
      if (!context.ebpfResults) context.ebpfResults = [];
      context.ebpfResults.push({ type: 'JIT', ...result.summary });
    }

    return result.findings;
  },
};
