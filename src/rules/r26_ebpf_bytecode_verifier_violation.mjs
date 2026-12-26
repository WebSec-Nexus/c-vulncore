// C-SEC-026: eBPF Bytecode Verifier Invariant & Register Safety Violation
// CWE-119: Improper Restriction of Operations within the Bounds of a Memory Buffer / CWE-843: Type Confusion
// OWASP: A08:2026 - Software and Data Integrity Failures

import { EbpfBytecodeVerifier } from '../ebpf/index.mjs';

export const rule = {
  id: 'C-SEC-026',
  name: 'eBPF Bytecode Verifier Invariant & Register Safety Violation',
  cwe: 'CWE-119',
  owasp: 'A08:2026 - Software and Data Integrity Failures',
  cvss: {
    score: 8.5,
    severity: 'HIGH',
    vector: 'CVSS:3.1/AV:A/AC:L/PR:N/UI:N/S:C/C:H/I:N/A:H',
  },

  check(ast, context) {
    const verifier = new EbpfBytecodeVerifier(context.options || {});
    const result = verifier.auditEbpfAst(ast, context.filePath || 'anonymous.c', context);

    if (context && typeof context === 'object') {
      if (!context.ebpfResults) context.ebpfResults = [];
      context.ebpfResults.push({ type: 'VERIFIER', ...result.summary });
    }

    return result.findings;
  },
};
