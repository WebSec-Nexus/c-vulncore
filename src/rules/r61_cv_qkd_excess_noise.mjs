// C-SEC-061: CV-QKD Channel Excess Noise Violation & Uncalibrated Shot Noise
// CWE-326: Inadequate Encryption Strength
// CWE-345: Insufficient Verification of Data Authenticity
// CWE-393: Return of Wrong Status Code
// OWASP: A02:2026 - Cryptographic Failures & A04:2026 - Insecure Design

import { CvQkdAuditor, CvQkdFindingType } from '../qkd/index.mjs';

export const rule = {
  id: 'C-SEC-061',
  name: 'CV-QKD Channel Excess Noise Violation & Uncalibrated Shot Noise',
  cwe: 'CWE-326',
  owasp: 'A02:2026 - Cryptographic Failures',
  cvss: {
    score: 8.5,
    severity: 'HIGH',
    vector: 'CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:C/C:H/I:H/A:N',
  },

  check(ast, context) {
    const auditor = new CvQkdAuditor(context.options || {});
    const result = auditor.auditCvQkdAst(ast, context.filePath || 'anonymous.c', context);

    if (context && typeof context === 'object') {
      if (!context.qkdResults) context.qkdResults = [];
      context.qkdResults.push({
        type: 'CV_QKD_EXCESS_NOISE',
        ...result.summary,
      });
    }

    return result.findings.filter((f) =>
      f.findingType === CvQkdFindingType.CV_QKD_EXCESS_NOISE_UNCHECKED ||
      f.findingType === CvQkdFindingType.CV_QKD_SHOT_NOISE_UNCALIBRATED ||
      f.findingType === CvQkdFindingType.CV_QKD_SECRET_KEY_CAPACITY_EXCEEDED
    );
  },
};
