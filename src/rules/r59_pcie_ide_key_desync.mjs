// C-SEC-059: PCIe IDE Link Session Key Desynchronization & Unencrypted Sideband Defect
// CWE-320: Key Management Errors
// CWE-362: Concurrent Execution using Shared Resource with Improper Synchronization (Race Condition)
// CWE-319: Cleartext Transmission of Sensitive Information
// OWASP: A02:2026 - Cryptographic Failures & A04:2026 - Insecure Design

import { PcieIdeCryptoAuditor } from '../cxl/index.mjs';

export const rule = {
  id: 'C-SEC-059',
  name: 'PCIe IDE Link Session Key Desynchronization & Unencrypted Sideband Defect',
  cwe: 'CWE-320',
  owasp: 'A02:2026 - Cryptographic Failures',
  cvss: {
    score: 8.7,
    severity: 'HIGH',
    vector: 'CVSS:3.1/AV:L/AC:H/PR:L/UI:N/S:C/C:H/I:H/A:N',
  },

  check(ast, context) {
    const auditor = new PcieIdeCryptoAuditor(context?.options || {});
    const result = auditor.auditPcieIdeAst(ast, context?.filePath || 'anonymous.c', context || {});

    if (context && typeof context === 'object') {
      if (!context.cxlResults) context.cxlResults = [];
      context.cxlResults.push({
        type: 'PCIE_IDE_KEY_DESYNC',
        ...result.summary,
      });
    }

    return result.findings;
  },
};
