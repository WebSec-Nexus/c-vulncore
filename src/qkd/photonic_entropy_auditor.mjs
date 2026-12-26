// Enterprise Photonic Entropy Source & Quantum RNG (QRNG) Auditor
// Static Analysis of Optical Entropy Drivers, SPAD Detectors, and SP 800-90B Continuous Health Testing
// CWE-338: Use of Cryptographically Weak Pseudo-Random Number Generator (PRNG)
// CWE-330: Use of Insufficiently Random Values
// CWE-1241: Use of Predictable Algorithm in Random Number Generator
// OWASP: A02:2026 - Cryptographic Failures & A04:2026 - Insecure Design
// Pure Node.js ESM - Zero third-party runtime dependencies

import { walk } from '../core/c_ast_parser.mjs';

/**
 * Photonic Entropy Finding Types.
 */
export const PhotonicFindingType = {
  PHOTONIC_MISSING_HEALTH_TEST: 'PHOTONIC_MISSING_HEALTH_TEST',
  PHOTONIC_UNCONDITIONED_BIAS_LEAK: 'PHOTONIC_UNCONDITIONED_BIAS_LEAK',
  PHOTONIC_AFTERPULSE_CORRELATION: 'PHOTONIC_AFTERPULSE_CORRELATION',
};

const PHOTONIC_SOURCE_PATTERNS = /qrng|spad|photonic|laser_phase|vacuum_noise|homodyne|photon_count|optical_entropy|quantum_rng|adc_sample/i;
const HEALTH_TEST_PATTERNS = /sp80090b|health_test|rct_test|apt_test|repetition_count|adaptive_proportion|continuous_health|nist_health/i;
const DEBIAS_CONDITIONING_PATTERNS = /von_neumann|toeplitz|hash_extractor|sha256_extract|entropy_condition|cbc_mac|whiten|debias/i;
const AFTERPULSE_PATTERNS = /afterpulse|dead_time|blanking_window|holdoff|pulse_window|coincidence_gate/i;
const ENTROPY_OUTPUT_PATTERNS = /random_bytes|entropy_pool|seed_prng|output_key|fill_entropy|crypto_rand/i;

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
  if (node.type === 'BinaryExpression') {
    return `${exprToString(node.left)} ${node.operator || ''} ${exprToString(node.right)}`;
  }
  if (node.type === 'CallExpression') {
    const callee = node.callee ? (node.callee.name || exprToString(node.callee)) : '';
    const args = (node.arguments || []).map(exprToString).join(', ');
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

export class PhotonicEntropyAuditor {
  constructor(options = {}) {
    this.options = options;
  }

  auditPhotonicEntropyAst(ast, filePath = 'anonymous.c', context = {}) {
    const findings = [];
    const summary = {
      photonicDriverDetected: false,
      totalPhotonicViolations: 0,
      missingHealthTestViolations: 0,
      unconditionedBiasViolations: 0,
      afterpulseCorrelationViolations: 0,
    };

    if (!ast) return { findings, summary };

    const sourceText = context.source || '';
    if (!PHOTONIC_SOURCE_PATTERNS.test(sourceText)) {
      return { findings, summary };
    }

    summary.photonicDriverDetected = true;

    const functions = [];
    walkTree(ast, (node) => {
      if (node.type === 'FunctionDeclaration' || node.type === 'FunctionDefinition') {
        functions.push(node);
      }
    });

    for (const fn of functions) {
      this._auditFunctionForPhotonic(fn, filePath, context, findings, summary);
    }

    summary.totalPhotonicViolations = findings.length;
    return { findings, summary };
  }

  _auditFunctionForPhotonic(fnNode, filePath, context, findings, summary) {
    const fnName = fnNode.name || '';
    const isPhotonicFn = PHOTONIC_SOURCE_PATTERNS.test(fnName);

    let readsRawPhotonicData = false;
    let rawReadNodeLine = 0;
    let hasSp80090bHealthTest = false;
    let hasDebiasingOrExtraction = false;
    let writesDirectlyToEntropyOutput = false;
    let outputLine = 0;

    let accessesSpadTimestamps = false;
    let spadTimestampLine = 0;
    let hasAfterpulseBlanking = false;

    walkTree(fnNode, (node) => {
      if (node.type === 'CallExpression') {
        const calleeName = node.callee ? (node.callee.name || exprToString(node.callee)) : '';
        const argsText = (node.arguments || []).map(exprToString).join(' ');

        if (PHOTONIC_SOURCE_PATTERNS.test(calleeName) || /read_adc|sample_detector|get_raw_bits/i.test(calleeName)) {
          readsRawPhotonicData = true;
          if (!rawReadNodeLine) rawReadNodeLine = node.line || 1;
        }

        if (/spad_read_arrival|photon_timestamp|time_to_digital|tdc_read/i.test(calleeName)) {
          accessesSpadTimestamps = true;
          if (!spadTimestampLine) spadTimestampLine = node.line || 1;
        }

        if (HEALTH_TEST_PATTERNS.test(calleeName) || HEALTH_TEST_PATTERNS.test(argsText)) {
          hasSp80090bHealthTest = true;
        }

        if (DEBIAS_CONDITIONING_PATTERNS.test(calleeName) || DEBIAS_CONDITIONING_PATTERNS.test(argsText)) {
          hasDebiasingOrExtraction = true;
        }

        if (AFTERPULSE_PATTERNS.test(calleeName) || AFTERPULSE_PATTERNS.test(argsText)) {
          hasAfterpulseBlanking = true;
        }

        if (ENTROPY_OUTPUT_PATTERNS.test(calleeName) || /memcpy|output_buffer/i.test(calleeName)) {
          writesDirectlyToEntropyOutput = true;
          if (!outputLine) outputLine = node.line || 1;
        }
      }

      if (node.type === 'IfStatement') {
        const condText = exprToString(node.test);
        if (HEALTH_TEST_PATTERNS.test(condText)) {
          hasSp80090bHealthTest = true;
        }
        if (AFTERPULSE_PATTERNS.test(condText)) {
          hasAfterpulseBlanking = true;
        }
      }
    });

    if ((readsRawPhotonicData || isPhotonicFn) && writesDirectlyToEntropyOutput) {
      if (!hasSp80090bHealthTest) {
        summary.missingHealthTestViolations++;
        findings.push({
          ruleId: 'C-SEC-037',
          title: 'Photonic Entropy Source Missing SP 800-90B Continuous Health Test',
          file: filePath,
          line: rawReadNodeLine || nodeLine(fnNode),
          severity: 'HIGH',
          cwe: 'CWE-338',
          owasp: 'A02:2026 - Cryptographic Failures',
          message: `Raw optical/photonic entropy read at line ${rawReadNodeLine} is transferred to random output without NIST SP 800-90B continuous health tests (Repetition Count Test & Adaptive Proportion Test). Hardware diode failure, thermal drift, or optical laser blinding will silently produce deterministic or zero-entropy outputs.`,
          findingType: PhotonicFindingType.PHOTONIC_MISSING_HEALTH_TEST,
          snippet: context.getLineText ? context.getLineText(rawReadNodeLine || nodeLine(fnNode)) : '',
          remediation: `Implement NIST SP 800-90B Section 4.4 health testing: if (!sp80090b_rct(sample) || !sp80090b_apt(sample)) { abort_entropy_read(); return ENTROPY_SOURCE_FAULT; }`,
        });
      }

      if (!hasDebiasingOrExtraction) {
        summary.unconditionedBiasViolations++;
        findings.push({
          ruleId: 'C-SEC-037',
          title: 'Unconditioned Photonic Physical Entropy Bias Leakage',
          file: filePath,
          line: outputLine || nodeLine(fnNode),
          severity: 'HIGH',
          cwe: 'CWE-330',
          owasp: 'A02:2026 - Cryptographic Failures',
          message: `Raw physical detector bits are written directly to entropy pool without algorithmic debiasing (Von Neumann) or cryptographic extraction (Toeplitz universal hashing / SHA-256). Physical skew and optical detector asymmetry compromise min-entropy.`,
          findingType: PhotonicFindingType.PHOTONIC_UNCONDITIONED_BIAS_LEAK,
          snippet: context.getLineText ? context.getLineText(outputLine || nodeLine(fnNode)) : '',
          remediation: `Pass raw photonic bits through an information-theoretic randomness extractor: toeplitz_hash_extractor(raw_bits, out_bits, seed) or von_neumann_debias().`,
        });
      }
    }

    if (accessesSpadTimestamps && !hasAfterpulseBlanking) {
      summary.afterpulseCorrelationViolations++;
      findings.push({
        ruleId: 'C-SEC-037',
        title: 'SPAD Detector Afterpulsing Correlation & Dead-Time Omission',
        file: filePath,
        line: spadTimestampLine || nodeLine(fnNode),
        severity: 'MEDIUM',
        cwe: 'CWE-1241',
        owasp: 'A04:2026 - Insecure Design',
        message: `Single-Photon Avalanche Diode (SPAD) arrival timestamps read at line ${spadTimestampLine} lack afterpulse holdoff / dead-time blanking window checks. Trapped charge release creates spurious temporal clustering and predictable bit correlations.`,
        findingType: PhotonicFindingType.PHOTONIC_AFTERPULSE_CORRELATION,
        snippet: context.getLineText ? context.getLineText(spadTimestampLine || nodeLine(fnNode)) : '',
        remediation: `Enforce a minimum dead-time blanking window: if ((curr_timestamp - last_timestamp) < SPAD_DEAD_TIME_NS) { discard_photon_event(); }`,
      });
    }
  }
}

function nodeLine(node) {
  return node && node.line ? node.line : 1;
}
