// C-SEC-034: Enclave Asynchronous Page Fault Controlled-Channel Leakage
// CWE-200: Exposure of Sensitive Information to an Unauthorized Actor
// CWE-385: Covert Channel (Controlled-Channel Side-Channel)
// CWE-1037: Processor Optimization Removal or Modification of Security-critical Code
// OWASP: A02:2026 - Cryptographic Failures & A04:2026 - Insecure Design

import { AepControlledChannelAuditor } from '../enclave/index.mjs';

export const rule = {
  id: 'C-SEC-034',
  name: 'Enclave Asynchronous Page Fault Controlled-Channel Leakage',
  cwe: 'CWE-200',
  owasp: 'A02:2026 - Cryptographic Failures',
  cvss: {
    score: 7.9,
    severity: 'HIGH',
    vector: 'CVSS:3.1/AV:L/AC:L/PR:H/UI:N/S:C/C:H/I:N/A:N',
  },

  check(ast, context) {
    const auditor = new AepControlledChannelAuditor(context.options || {});
    const result = auditor.auditAepControlledChannelAst(ast, context.filePath || 'anonymous.c', context);

    if (context && typeof context === 'object') {
      if (!context.enclaveResults) context.enclaveResults = [];
      context.enclaveResults.push({
        type: 'ENCLAVE_AEP',
        ...result.summary,
      });
    }

    return result.findings;
  },
};
