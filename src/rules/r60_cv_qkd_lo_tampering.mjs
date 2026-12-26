// C-SEC-060: CV-QKD Local Oscillator Intensity Tampering & Phase Drift Defect
// CWE-319: Cleartext Transmission of Sensitive Information
// CWE-327: Use of a Broken or Risky Cryptographic Algorithm
// CWE-399: Resource Management Errors (Hardware Saturation)
// OWASP: A02:2026 - Cryptographic Failures & A04:2026 - Insecure Design

import { CvQkdAuditor, CvQkdFindingType } from '../qkd/index.mjs';

export const rule = {
  id: 'C-SEC-060',
  name: 'CV-QKD Local Oscillator Intensity Tampering & Phase Drift Defect',
  cwe: 'CWE-319',
  owasp: 'A02:2026 - Cryptographic Failures',
  cvss: {
    score: 8.8,
    severity: 'HIGH',
    vector: 'CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:C/C:H/I:H/A:N',
  },

  check(ast, context) {
    const auditor = new CvQkdAuditor(context.options || {});
    const result = auditor.auditCvQkdAst(ast, context.filePath || 'anonymous.c', context);

    if (context && typeof context === 'object') {
      if (!context.qkdResults) context.qkdResults = [];
      context.qkdResults.push({
        type: 'CV_QKD_LO_TAMPERING',
        ...result.summary,
      });
    }

    return result.findings.filter((f) =>
      f.findingType === CvQkdFindingType.CV_QKD_LO_INTENSITY_TAMPERING ||
      f.findingType === CvQkdFindingType.CV_QKD_PHASE_NOISE_UNCOMPENSATED ||
      f.findingType === CvQkdFindingType.CV_QKD_DETECTOR_SATURATION_UNCHECKED
    );
  },
};
