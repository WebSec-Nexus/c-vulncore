// Enterprise Continuous-Variable Quantum Key Distribution (CV-QKD) Auditor
// Static Analysis of Gaussian-Modulated Coherent States (GMCS), Local Oscillator (LO) Tampering,
// Pilot Phase Drift Compensation, Balanced Homodyne Saturation, Excess Noise, Shot Noise Calibration,
// and Asymptotic Secret Key Capacity Violations
// Vulnerability C-SEC-060 (CWE-319 / CWE-327 / CWE-399, CVSS 8.8 High)
// Vulnerability C-SEC-061 (CWE-326 / CWE-345 / CWE-393, CVSS 8.5 High)
// Pure Node.js ESM - Zero third-party runtime dependencies

import { walk } from '../core/c_ast_parser.mjs';

/**
 * CV-QKD Finding Types.
 */
export const CvQkdFindingType = Object.freeze({
  CV_QKD_LO_INTENSITY_TAMPERING: 'CV_QKD_LO_INTENSITY_TAMPERING',
  CV_QKD_PHASE_NOISE_UNCOMPENSATED: 'CV_QKD_PHASE_NOISE_UNCOMPENSATED',
  CV_QKD_DETECTOR_SATURATION_UNCHECKED: 'CV_QKD_DETECTOR_SATURATION_UNCHECKED',
  CV_QKD_EXCESS_NOISE_UNCHECKED: 'CV_QKD_EXCESS_NOISE_UNCHECKED',
  CV_QKD_SHOT_NOISE_UNCALIBRATED: 'CV_QKD_SHOT_NOISE_UNCALIBRATED',
  CV_QKD_SECRET_KEY_CAPACITY_EXCEEDED: 'CV_QKD_SECRET_KEY_CAPACITY_EXCEEDED',

  // Backward-compatibility aliases
  CV_QKD_LO_INTENSITY_UNVALIDATED: 'CV_QKD_LO_INTENSITY_TAMPERING',
  CV_QKD_HOMODYNE_DETECTOR_SATURATION_UNCHECKED: 'CV_QKD_DETECTOR_SATURATION_UNCHECKED',
  CV_QKD_PHASE_NOISE_CALIBRATION_OMITTED: 'CV_QKD_PHASE_NOISE_UNCOMPENSATED',
  CV_QKD_EXCESS_NOISE_THRESHOLD_UNASSERTED: 'CV_QKD_EXCESS_NOISE_UNCHECKED',
  CV_QKD_SHOT_NOISE_UNIT_UNCALIBRATED: 'CV_QKD_SHOT_NOISE_UNCALIBRATED',
  CV_QKD_UNPHYSICAL_QUADRATURE_VARIANCE: 'CV_QKD_SECRET_KEY_CAPACITY_EXCEEDED',
});

/**
 * CV-QKD Protocol Types.
 */
export const CvQkdProtocolType = Object.freeze({
  GMCS: 'CV_QKD_GMCS',
  GMCS_HOMODYNE: 'GMCS_HOMODYNE',
  GMCS_HETERODYNE: 'GMCS_HETERODYNE',
  DISCRETE_MODULATED: 'DISCRETE_MODULATED',
  LLO: 'CV_QKD_LLO',
  TLO: 'CV_QKD_TLO',
  ALL: 'all',
});

/**
 * CV-QKD Physical & Mathematical Constants.
 */
export const CV_QKD_CONSTANTS = Object.freeze({
  MAX_EXCESS_NOISE_RATIO: 0.05,            // Maximum channel excess noise xi <= 0.05 SNU
  LO_POWER_TOLERANCE: 0.05,                // 5% allowable Local Oscillator power deviation
  HOMODYNE_SATURATION_VOLTAGE: 2.0,        // 2.0V photodiode linear saturation limit
  MIN_RECONCILIATION_EFFICIENCY_BETA: 0.95, // 95% reverse reconciliation efficiency
  SHOT_NOISE_CALIBRATION_INTERVAL: 1000,   // Max pulses between dynamic vacuum calibrations
  MIN_PILOT_SNR_DB: 15.0,                  // Minimum pilot tone SNR for phase tracking

  // Backward-compatibility aliases
  DEFAULT_MAX_EXCESS_NOISE_SNU: 0.05,
  MIN_QUADRATURE_VARIANCE_SNU: 1.0,
  MAX_LO_INTENSITY_FLUCTUATION: 0.05,
  HOMODYNE_SATURATION_VOLTAGE_V: 2.0,
  ADC_MAX_CODE_16BIT: 65535,
});

const CV_QKD_CONTEXT_PATTERNS = /cv[-_]?qkd|continuous[-_]?variable|gmcs|gaussian[-_]?modulated|homodyne|heterodyne|quadrature|\bp_lo\b|local[-_]?oscillator|pilot[-_]?tone|pilot[-_]?pulse|shot[-_]?noise|vacuum[-_]?noise|excess[-_]?noise|\bxi_max\b|\bholevo\b|\bchi_be\b|\bi_ab\b|bhd_read|read_lo/i;

function walkTree(node, callback) {
  walk(node, {
    enter(child) {
      if (child && child.type) {
        callback(child);
      }
    },
  });
}

function exprToString(node) {
  if (!node) return '';
  if (typeof node === 'string') return node;
  if (node.type === 'Identifier') return node.name || '';
  if (node.type === 'Literal') return String(node.value !== undefined ? node.value : '');
  if (node.type === 'CastExpression') return exprToString(node.expression);
  if (node.type === 'UnaryExpression') return `${node.operator || ''}${exprToString(node.argument)}`;
  if (node.type === 'BinaryExpression') {
    return `${exprToString(node.left)} ${node.operator || ''} ${exprToString(node.right)}`;
  }
  if (node.type === 'CallExpression') {
    const callee = node.callee ? (node.callee.name || exprToString(node.callee)) : '';
    const args = (node.args || node.arguments || []).map(exprToString).join(', ');
    return `${callee}(${args})`;
  }
  if (node.type === 'MemberExpression') {
    return `${exprToString(node.object)}.${exprToString(node.property)}`;
  }
  if (node.type === 'ArrayAccessExpression') {
    return `${exprToString(node.object)}[${exprToString(node.index)}]`;
  }
  return '';
}

function nodeLine(node) {
  return node && node.line ? node.line : 1;
}

export class CvQkdAuditor {
  constructor(options = {}) {
    this.options = options;
    this.maxExcessNoise = options.maxExcessNoise || CV_QKD_CONSTANTS.MAX_EXCESS_NOISE_RATIO;
    this.loPowerTolerance = options.loPowerTolerance || CV_QKD_CONSTANTS.LO_POWER_TOLERANCE;
    this.saturationVoltage = options.saturationVoltage || CV_QKD_CONSTANTS.HOMODYNE_SATURATION_VOLTAGE;
    this.minBeta = options.minBeta || CV_QKD_CONSTANTS.MIN_RECONCILIATION_EFFICIENCY_BETA;
  }

  /**
   * Detect whether source or AST belongs to a Continuous-Variable QKD subsystem.
   */
  detectCvQkd(ast, sourceText = '') {
    const text = sourceText || '';
    if (!CV_QKD_CONTEXT_PATTERNS.test(text)) {
      return null;
    }
    if (/llo|local[-_]?local[-_]?oscillator|pilot[-_]?tone|pilot[-_]?pulse/i.test(text)) {
      return 'CV_QKD_LLO';
    }
    if (/tlo|transmitted[-_]?local[-_]?oscillator|transmitted[-_]?lo/i.test(text)) {
      return 'CV_QKD_TLO';
    }
    if (/heterodyne/i.test(text)) {
      return 'CV_QKD_HETERODYNE';
    }
    if (/homodyne|gmcs|gaussian[-_]?modulated/i.test(text)) {
      return 'CV_QKD_GMCS';
    }
    return 'CV_QKD_GENERIC';
  }

  /**
   * Audit AST and source for CV-QKD vulnerabilities (C-SEC-060 and C-SEC-061).
   */
  auditCvQkdAst(ast, filePath = 'anonymous.c', context = {}) {
    const findings = [];
    const summary = {
      cvQkdDetected: false,
      cvQkdScheme: null,
      totalViolations: 0,
      loIntensityTamperingViolations: 0,
      phaseNoiseViolations: 0,
      detectorSaturationViolations: 0,
      excessNoiseViolations: 0,
      shotNoiseViolations: 0,
      secretKeyCapacityViolations: 0,
    };

    if (!ast) return { findings, summary };

    const sourceText = context.source || '';
    const detectedScheme = this.detectCvQkd(ast, sourceText);
    if (!detectedScheme) {
      return { findings, summary };
    }

    summary.cvQkdDetected = true;
    summary.cvQkdScheme = detectedScheme;

    const functions = [];
    walkTree(ast, (node) => {
      if (node.type === 'FunctionDeclaration' || node.type === 'FunctionDefinition') {
        functions.push(node);
      }
    });

    for (const fn of functions) {
      this._auditFunctionForCvQkd(fn, filePath, context, findings, summary);
    }

    summary.totalViolations = findings.length;
    return { findings, summary };
  }

  _auditFunctionForCvQkd(fnNode, filePath, context, findings, summary) {
    const fnName = fnNode.name || '';
    const rawFnText = this._getFunctionSource(fnNode, context);
    const fnText = rawFnText.replace(/\/\/.*$/gm, '').replace(/\/\*[\s\S]*?\*\//g, '');
    const startLine = nodeLine(fnNode);

    // =========================================================================
    // 1. C-SEC-060: Local Oscillator (LO) Intensity Tampering & Optical Blinding
    // =========================================================================
    const readsLoPower = /read_lo|measure_lo|sample_lo|p_lo|lo_power|lo_intensity/i.test(fnText);
    if (readsLoPower) {
      // Must check both lower and upper fluctuation bounds (or tolerance / fabs), not just positive > 0
      const hasStrictLoCheck = (
        (/CV_QKD_LO_MAX|CV_QKD_LO_MIN|LO_MAX|LO_MIN|LO_POWER_TOLERANCE|tolerance/i.test(fnText)) ||
        (/fabs\s*\(.*lo_power/i.test(fnText)) ||
        (/lo_power\s*>\s*[0-9]+(\.[0-9]+)?/i.test(fnText) && /lo_power\s*<\s*[0-9]+(\.[0-9]+)?/i.test(fnText)) ||
        (/check_lo|verify_lo|assert_lo/i.test(fnText))
      ) && (/return\s+-[0-9A-Z_]+|goto\s+|abort\(/i.test(fnText));

      if (!hasStrictLoCheck) {
        summary.loIntensityTamperingViolations++;
        findings.push({
          ruleId: 'C-SEC-060',
          title: 'CV-QKD Local Oscillator Intensity Tampering & Optical Blinding',
          file: filePath,
          line: startLine,
          severity: 'HIGH',
          cwe: 'CWE-319',
          owasp: 'A02:2026 - Cryptographic Failures',
          cvss: {
            score: 8.8,
            severity: 'HIGH',
            vector: 'CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:C/C:H/I:H/A:N',
          },
          message: `Local Oscillator (LO) optical power without validating intensity fluctuation limits (tolerance <= ${(this.loPowerTolerance * 100).toFixed(0)}%). An adversary can execute optical blinding or alter LO intensity to manipulate Bob's quadrature measurement scale without detection.`,
          findingType: CvQkdFindingType.CV_QKD_LO_INTENSITY_TAMPERING,
          snippet: context.getLineText ? context.getLineText(startLine) : '',
          remediation: `Assert LO intensity within calibrated bounds: if (lo_power < CV_QKD_LO_MIN_POWER || lo_power > CV_QKD_LO_MAX_POWER) return -1;`,
        });
      }
    }

    // =========================================================================
    // 2. C-SEC-060: Balanced Homodyne Photodiode Saturation & Clipping Unchecked
    // =========================================================================
    // Identify functions acquiring raw homodyne samples/photodiode voltages (excluding functions whose purpose is phase drift)
    const readsHomodyneSample = (
      /bhd_read|read_homodyne|sample_homodyne|homodyne_voltage|photodiode_voltage|adc_code/i.test(fnText)
    ) && !/phase_drift/i.test(fnName);

    if (readsHomodyneSample) {
      const hasSaturationCheck = (
        /HOMODYNE_V_SAT|V_SAT|SAT_CODE|SAT_VOLTAGE|saturation|is_saturated|check_saturation|clipping/i.test(fnText)
      ) && (/return\s+-[0-9A-Z_]+|goto\s+|abort\(/i.test(fnText));

      if (!hasSaturationCheck) {
        summary.detectorSaturationViolations++;
        findings.push({
          ruleId: 'C-SEC-060',
          title: 'CV-QKD Homodyne Detector Saturation & Clipping Unchecked',
          file: filePath,
          line: startLine,
          severity: 'HIGH',
          cwe: 'CWE-399',
          owasp: 'A04:2026 - Insecure Design',
          cvss: {
            score: 8.8,
            severity: 'HIGH',
            vector: 'CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:C/C:H/I:H/A:N',
          },
          message: `Homodyne detector raw sample, balanced homodyne detector (BHD) photocurrent or ADC samples without checking against the photodiode saturation threshold (voltage < ${this.saturationVoltage}V). Operating within detector saturation non-linearities suppresses quantum noise variance and masks eavesdropper presence.`,
          findingType: CvQkdFindingType.CV_QKD_DETECTOR_SATURATION_UNCHECKED,
          snippet: context.getLineText ? context.getLineText(startLine) : '',
          remediation: `Assert detector linearity: if (photodiode_voltage >= CV_QKD_HOMODYNE_V_SAT) return -2;`,
        });
      }
    }

    // =========================================================================
    // 3. C-SEC-060: Pilot Phase Drift Compensation Omission
    // =========================================================================
    const tracksPhaseDrift = /pilot_phase|phase_drift|pilot_pulses|estimate_phase_drift/i.test(fnText);
    if (tracksPhaseDrift) {
      const hasPhaseCompensation = /compensate_phase|rotate_quadratures|phase_compensation|apply_phase/i.test(fnText);
      if (!hasPhaseCompensation) {
        summary.phaseNoiseViolations++;
        findings.push({
          ruleId: 'C-SEC-060',
          title: 'CV-QKD Pilot Tone Phase Drift Compensation Omission',
          file: filePath,
          line: startLine,
          severity: 'HIGH',
          cwe: 'CWE-327',
          owasp: 'A04:2026 - Insecure Design',
          cvss: {
            score: 8.8,
            severity: 'HIGH',
            vector: 'CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:C/C:H/I:H/A:N',
          },
          message: `Pilot tone phase drift estimation was identified without calibrating phase noise drift against reference pilot pulses or active quadrature rotation applied prior to key reconciliation. Uncompensated laser phase drift destroys quadrature correlation and exposes the channel to phase-shift attacks.`,
          findingType: CvQkdFindingType.CV_QKD_PHASE_NOISE_UNCOMPENSATED,
          snippet: context.getLineText ? context.getLineText(startLine) : '',
          remediation: `Compensate phase drift using pilot reference: compensate_phase(sample, pilot_phase);`,
        });
      }
    }

    // =========================================================================
    // 4. C-SEC-061: Channel Excess Noise Bound Assertion Omission
    // =========================================================================
    const evaluatesExcessNoise = /evaluate_channel_noise|calc_excess_noise|estimate_excess_noise|computed_xi/i.test(fnText);
    if (evaluatesExcessNoise) {
      const hasExcessNoiseAbort = (
        /MAX_EXCESS_NOISE|null[-_]?key|threshold|computed_xi\s*>|excess_noise\s*>/i.test(fnText)
      ) && (/return\s+-[0-9A-Z_]+|goto\s+|abort\(/i.test(fnText));

      if (!hasExcessNoiseAbort) {
        summary.excessNoiseViolations++;
        findings.push({
          ruleId: 'C-SEC-061',
          title: 'CV-QKD Channel Excess Noise Bound Assertion Omission',
          file: filePath,
          line: startLine,
          severity: 'HIGH',
          cwe: 'CWE-345',
          owasp: 'A02:2026 - Cryptographic Failures',
          cvss: {
            score: 8.5,
            severity: 'HIGH',
            vector: 'CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:C/C:H/I:H/A:N',
          },
          message: `Channel excess noise is computed without asserting the theoretical security threshold against the null-key Holevo information threshold (xi <= ${this.maxExcessNoise} SNU) before key reconciliation. Excessive channel noise indicates eavesdropping or channel degradation beyond the distillability limit.`,
          findingType: CvQkdFindingType.CV_QKD_EXCESS_NOISE_UNCHECKED,
          snippet: context.getLineText ? context.getLineText(startLine) : '',
          remediation: `Enforce mandatory excess noise abort: if (computed_xi > CV_QKD_MAX_EXCESS_NOISE_SNU || computed_xi < 0.0) return -2;`,
        });
      }
    }

    // =========================================================================
    // 5. C-SEC-061: Static or Uncalibrated Shot Noise Vacuum Defect
    // =========================================================================
    // Functions that compute raw variance or normalize quadratures without dividing by calibrated SNU
    const computesVariance = (
      /calculate_raw_variance|snu_calibration/i.test(fnText)
    ) && !/unphysical/i.test(fnName);

    if (computesVariance) {
      const hasSnuDivision = (
        /\/\s*n0_shot_noise|\/\s*n0_snu|\/\s*calibrated_n0|calibrate_shot_noise/i.test(fnText)
      );

      if (!hasSnuDivision) {
        summary.shotNoiseViolations++;
        findings.push({
          ruleId: 'C-SEC-061',
          title: 'CV-QKD Static or Uncalibrated Shot Noise Vacuum Defect',
          file: filePath,
          line: startLine,
          severity: 'HIGH',
          cwe: 'CWE-326',
          owasp: 'A04:2026 - Insecure Design',
          cvss: {
            score: 8.5,
            severity: 'HIGH',
            vector: 'CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:C/C:H/I:H/A:N',
          },
          message: `Vacuum state shot noise variance (N_0) is used without calibrating or normalizing against shot-noise units (N_0 / SNU) prior to parameter estimation. Static or uncalibrated shot noise enables optical calibration and blinding attacks.`,
          findingType: CvQkdFindingType.CV_QKD_SHOT_NOISE_UNCALIBRATED,
          snippet: context.getLineText ? context.getLineText(startLine) : '',
          remediation: `Dynamically normalize quadrature variance to calibrated shot-noise unit: double var_x = calculate_raw_variance(quadratures, count) / n0_shot_noise;`,
        });
      }
    }

    // =========================================================================
    // 6. C-SEC-061: Negative Secret Key Capacity / Unphysical Variance Violation
    // =========================================================================
    const checksVarianceBoundOrKeyExtraction = (
      /unphysical_variance|extract_secret_key|secret_key_rate|key_capacity/i.test(fnText)
    );

    if (checksVarianceBoundOrKeyExtraction) {
      const hasCapacityOrUncertaintyCheck = (
        /MIN_VARIANCE_SNU|var_x\s*<\s*1\.0|secret_key_rate\s*<=\s*0|key_capacity\s*<=\s*0/i.test(fnText)
      ) && (/return\s+-[0-9A-Z_]+|goto\s+|abort\(/i.test(fnText));

      if (!hasCapacityOrUncertaintyCheck) {
        summary.secretKeyCapacityViolations++;
        findings.push({
          ruleId: 'C-SEC-061',
          title: 'CV-QKD Negative Secret Key Capacity Key Extraction Violation',
          file: filePath,
          line: startLine,
          severity: 'HIGH',
          cwe: 'CWE-393',
          owasp: 'A02:2026 - Cryptographic Failures',
          cvss: {
            score: 8.5,
            severity: 'HIGH',
            vector: 'CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:C/C:H/I:H/A:N',
          },
          message: `Secret key extraction or variance acceptance is invoked without verifying physical quantum uncertainty bounds (V >= 1.0 SNU) or positive secret key capacity (K > 0). Proceeding when Holevo information exceeds mutual information produces keys compromised by Eve.`,
          findingType: CvQkdFindingType.CV_QKD_SECRET_KEY_CAPACITY_EXCEEDED,
          snippet: context.getLineText ? context.getLineText(startLine) : '',
          remediation: `Assert physical quantum boundary and positive capacity: if (var_x < CV_QKD_MIN_VARIANCE_SNU) return -1;`,
        });
      }
    }
  }

  _getFunctionSource(fnNode, context) {
    const lines = context.lines || (context.source ? context.source.split(/\r?\n/) : null);
    if (!lines) return '';
    const startLine = fnNode.line || 1;
    let braceCount = 0;
    let foundOpen = false;
    let endLine = startLine;
    for (let i = startLine - 1; i < lines.length; i++) {
      const line = lines[i];
      for (const char of line) {
        if (char === '{') {
          braceCount++;
          foundOpen = true;
        } else if (char === '}') {
          braceCount--;
        }
      }
      endLine = i + 1;
      if (foundOpen && braceCount <= 0) {
        break;
      }
    }
    return lines.slice(startLine - 1, endLine).join('\n');
  }
}
