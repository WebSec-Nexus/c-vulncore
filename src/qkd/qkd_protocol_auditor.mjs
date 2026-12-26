// Enterprise Quantum Key Distribution (QKD) & Sifting Protocol Auditor
// Static Analysis of BB84, Decoy-State QKD, and Optical Sifting Implementations
// CWE-327: Use of a Broken or Risky Cryptographic Algorithm
// CWE-345: Insufficient Verification of Data Authenticity
// CWE-754: Improper Check for Unusual or Exceptional Conditions
// OWASP: A02:2026 - Cryptographic Failures & A04:2026 - Insecure Design
// Pure Node.js ESM - Zero third-party runtime dependencies

import { walk } from '../core/c_ast_parser.mjs';

/**
 * QKD Finding Types.
 */
export const QkdFindingType = {
  QKD_UNABORTED_EXCESSIVE_QBER: 'QKD_UNABORTED_EXCESSIVE_QBER',
  QKD_UNPURGED_TEST_BITS_LEAK: 'QKD_UNPURGED_TEST_BITS_LEAK',
  QKD_DECOY_YIELD_DEFECT: 'QKD_DECOY_YIELD_DEFECT',
  QKD_INSECURE_SIFTING_CHANNEL: 'QKD_INSECURE_SIFTING_CHANNEL',
};

/**
 * QKD Protocol Schemes.
 */
export const QkdProtocolType = {
  BB84: 'BB84',
  DECOY_STATE: 'DECOY_STATE',
  E91: 'E91',
  COW: 'COW',
  GENERIC_QKD: 'GENERIC_QKD',
};

const QKD_CONTEXT_PATTERNS = /qkd|bb84|decoy|sifted|qber|quantum_key|alice_bob|photon_yield|basis_reconcil/i;
const QBER_NAME_PATTERNS = /qber|error_rate|quantum_bit_error|bit_error_rate|eavesdrop_estimate/i;
const TEST_BIT_PATTERNS = /test_bits|sample_bits|disclosed_bits|revealed_indices|test_sample/i;
const RECONCILIATION_FUNCS = /reconciliation|error_correct|cascade|ldpc|winnow|privacy_amplif|toeplitz|generate_final_key/i;
const ABORT_PURGE_PATTERNS = /abort|zeroize|wipe|purge|discard|reject|qkd_abort|memset_s|explicit_bzero/i;
const DECOY_YIELD_PATTERNS = /decoy_yield|calc_y1|single_photon_yield|vacuum_yield|gain_mu|gain_nu/i;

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

export class QkdProtocolAuditor {
  constructor(options = {}) {
    this.options = options;
    this.maxQberThreshold = options.maxQberThreshold || 0.11;
  }

  detectQkdProtocol(ast, sourceText) {
    const text = sourceText || '';
    if (/decoy[-_]?state|signal_intensity|vacuum_intensity|\bmu\b.*\bnu\b/i.test(text)) {
      return QkdProtocolType.DECOY_STATE;
    }
    if (/bb84|rectilinear|diagonal|sifting|basis_match/i.test(text)) {
      return QkdProtocolType.BB84;
    }
    if (/e91|entangle|bell_state|chsh/i.test(text)) {
      return QkdProtocolType.E91;
    }
    if (/cow[-_]?protocol|coherent_one_way/i.test(text)) {
      return QkdProtocolType.COW;
    }
    if (QKD_CONTEXT_PATTERNS.test(text)) {
      return QkdProtocolType.GENERIC_QKD;
    }
    return null;
  }

  auditQkdProtocolAst(ast, filePath = 'anonymous.c', context = {}) {
    const findings = [];
    const summary = {
      qkdProtocolDetected: null,
      totalQkdViolations: 0,
      qberAbortViolations: 0,
      testBitsLeakViolations: 0,
      decoyYieldViolations: 0,
      siftingChannelViolations: 0,
    };

    if (!ast) return { findings, summary };

    const sourceText = context.source || '';
    const protocol = this.detectQkdProtocol(ast, sourceText);
    summary.qkdProtocolDetected = protocol;

    if (!protocol && !QKD_CONTEXT_PATTERNS.test(sourceText)) {
      return { findings, summary };
    }

    const functions = [];
    walkTree(ast, (node) => {
      if (node.type === 'FunctionDeclaration' || node.type === 'FunctionDefinition') {
        functions.push(node);
      }
    });

    for (const fn of functions) {
      this._auditFunctionForQkd(fn, filePath, context, findings, summary);
    }

    summary.totalQkdViolations = findings.length;
    return { findings, summary };
  }

  _auditFunctionForQkd(fnNode, filePath, context, findings, summary) {
    let qberVar = null;
    let qberCalculatedLine = 0;
    let hasStrictQberAbort = false;
    let hasSoftWarningOnly = false;
    let errorCorrectionInvoked = false;
    let errorCorrectionLine = 0;

    let testBitsSampled = false;
    let testBitsSampledLine = 0;
    let testBitsPurged = false;
    let privacyAmplificationInvoked = false;
    let privacyAmplificationLine = 0;

    let hasDecoyCalculation = false;
    let decoyCalculationLine = 0;
    let hasDecoyYieldBoundsCheck = false;

    let hasUnauthenticatedSifting = false;
    let siftingLine = 0;

    walkTree(fnNode, (node) => {
      // 1. Detect Variable Declarations
      if (node.type === 'VariableDeclaration') {
        const decls = node.declarators || [];
        for (const d of decls) {
          const varName = d.name || '';
          if (QBER_NAME_PATTERNS.test(varName)) {
            qberVar = varName;
            qberCalculatedLine = node.line || 1;
          }
          if (TEST_BIT_PATTERNS.test(varName)) {
            testBitsSampled = true;
            testBitsSampledLine = node.line || 1;
          }
          if (DECOY_YIELD_PATTERNS.test(varName)) {
            hasDecoyCalculation = true;
            decoyCalculationLine = node.line || 1;
          }
        }
      }

      // 2. Detect Assignment Expressions
      if (node.type === 'AssignmentExpression') {
        const leftName = exprToString(node.left);
        if (QBER_NAME_PATTERNS.test(leftName)) {
          qberVar = leftName;
          qberCalculatedLine = node.line || 1;
        }
        if (DECOY_YIELD_PATTERNS.test(leftName)) {
          hasDecoyCalculation = true;
          decoyCalculationLine = node.line || 1;
        }
      }

      // 3. Detect Conditionals
      if (node.type === 'IfStatement') {
        const condText = exprToString(node.test);
        if (QBER_NAME_PATTERNS.test(condText) || (qberVar && condText.includes(qberVar))) {
          const consequentStr = JSON.stringify(node.consequent || '');
          const isAbort = ABORT_PURGE_PATTERNS.test(consequentStr) || /return\s+-[0-9A-Z_]+|goto\s+abort/i.test(consequentStr);
          if (isAbort && !/warning|warn/i.test(consequentStr)) {
            hasStrictQberAbort = true;
          } else {
            hasSoftWarningOnly = true;
          }
        }
        if (DECOY_YIELD_PATTERNS.test(condText) || /calc_y1|gain_mu|y1/i.test(condText)) {
          hasDecoyYieldBoundsCheck = true;
        }
      }

      // 4. Detect Function Calls
      if (node.type === 'CallExpression') {
        const calleeName = node.callee ? (node.callee.name || exprToString(node.callee)) : '';
        const argsText = (node.arguments || []).map(exprToString).join(' ');

        if (TEST_BIT_PATTERNS.test(calleeName) || TEST_BIT_PATTERNS.test(argsText)) {
          testBitsSampled = true;
          if (!testBitsSampledLine) testBitsSampledLine = node.line || 1;
        }

        if (/purge|remove|filter|excise|strip/i.test(calleeName) && TEST_BIT_PATTERNS.test(argsText + calleeName)) {
          testBitsPurged = true;
        }

        if (RECONCILIATION_FUNCS.test(calleeName)) {
          if (/privacy_amplif|toeplitz|final_key/i.test(calleeName)) {
            privacyAmplificationInvoked = true;
            privacyAmplificationLine = node.line || 1;
          } else {
            errorCorrectionInvoked = true;
            errorCorrectionLine = node.line || 1;
          }
        }

        if (DECOY_YIELD_PATTERNS.test(calleeName) || /estimate_yield|calc_single_photon/i.test(calleeName)) {
          hasDecoyCalculation = true;
          if (!decoyCalculationLine) decoyCalculationLine = node.line || 1;
        }

        if (/send_sifting|announce_bases|send_basis_match/i.test(calleeName)) {
          siftingLine = node.line || 1;
          if (!/auth|hmac|gmac|mac|signed/i.test(calleeName + argsText)) {
            hasUnauthenticatedSifting = true;
          }
        }
      }
    });

    // 1. QBER without strict abort
    if (qberVar && (errorCorrectionInvoked || privacyAmplificationInvoked)) {
      if (!hasStrictQberAbort || hasSoftWarningOnly) {
        summary.qberAbortViolations++;
        findings.push({
          ruleId: 'C-SEC-036',
          title: 'QKD Sifting Protocol & QBER Threshold Bypass',
          file: filePath,
          line: qberCalculatedLine || nodeLine(fnNode),
          severity: 'HIGH',
          cwe: 'CWE-754',
          owasp: 'A02:2026 - Cryptographic Failures',
          message: `Quantum Bit Error Rate variable '${qberVar}' is computed without a strict information-theoretic threshold abort gate (<= ${this.maxQberThreshold * 100}%) prior to reconciliation/privacy amplification at line ${errorCorrectionLine || privacyAmplificationLine}. An eavesdropper (Eve) exceeding the theoretical disturbance bound can compromise the secret session key.`,
          findingType: QkdFindingType.QKD_UNABORTED_EXCESSIVE_QBER,
          snippet: context.getLineText ? context.getLineText(qberCalculatedLine || nodeLine(fnNode)) : '',
          remediation: `Enforce a mandatory abort check: if (${qberVar} > MAX_QBER_THRESHOLD) { memset_s(sifted_key, key_len, 0, key_len); return QKD_ABORT_EAVESDROPPER_DETECTED; }`,
        });
      }
    }

    // 2. Test bits leak
    if (testBitsSampled && privacyAmplificationInvoked && !testBitsPurged) {
      summary.testBitsLeakViolations++;
      findings.push({
        ruleId: 'C-SEC-036',
        title: 'QKD Publicly Disclosed Test Bits Residual Leak',
        file: filePath,
        line: testBitsSampledLine || nodeLine(fnNode),
        severity: 'HIGH',
        cwe: 'CWE-327',
        owasp: 'A02:2026 - Cryptographic Failures',
        message: `Sifted test bits disclosed publicly over classical channel for QBER estimation are retained in key buffer and not purged before privacy amplification at line ${privacyAmplificationLine}. Publicly announced bits directly leak secret key entropy.`,
        findingType: QkdFindingType.QKD_UNPURGED_TEST_BITS_LEAK,
        snippet: context.getLineText ? context.getLineText(testBitsSampledLine || nodeLine(fnNode)) : '',
        remediation: `Purge all publicly announced test bit indices from the sifted key buffer prior to executing universal hashing (Toeplitz matrix) privacy amplification.`,
      });
    }

    // 3. Decoy yield defect
    if (hasDecoyCalculation && !hasDecoyYieldBoundsCheck) {
      summary.decoyYieldViolations++;
      findings.push({
        ruleId: 'C-SEC-036',
        title: 'Decoy-State QKD Single-Photon Yield Parameter Defect',
        file: filePath,
        line: decoyCalculationLine || nodeLine(fnNode),
        severity: 'MEDIUM',
        cwe: 'CWE-345',
        owasp: 'A04:2026 - Insecure Design',
        message: `Decoy-state single-photon yield or background count calculation lacks mathematical non-negativity and probability bound assertion (0 <= Y_1 <= 1), leaving post-processing vulnerable to Photon Number Splitting (PNS) attacks.`,
        findingType: QkdFindingType.QKD_DECOY_YIELD_DEFECT,
        snippet: context.getLineText ? context.getLineText(decoyCalculationLine || nodeLine(fnNode)) : '',
        remediation: `Assert statistical lower bounds: if (calc_y1 < 0.0 || calc_y1 > 1.0) { return -1.0; }`,
      });
    }

    // 4. Insecure sifting channel
    if (hasUnauthenticatedSifting) {
      summary.siftingChannelViolations++;
      findings.push({
        ruleId: 'C-SEC-036',
        title: 'Unauthenticated QKD Sifting Basis Channel',
        file: filePath,
        line: siftingLine || nodeLine(fnNode),
        severity: 'HIGH',
        cwe: 'CWE-345',
        owasp: 'A05:2026 - Security Misconfiguration',
        message: `QKD basis reconciliation message transmitted without cryptographic message authentication (HMAC/Wegman-Carter MAC), enabling man-in-the-middle basis manipulation attacks.`,
        findingType: QkdFindingType.QKD_INSECURE_SIFTING_CHANNEL,
        snippet: context.getLineText ? context.getLineText(siftingLine || nodeLine(fnNode)) : '',
        remediation: `Authenticate all classical sifting messages using information-theoretically secure Wegman-Carter polynomial MAC or HMAC.`,
      });
    }
  }
}

function nodeLine(node) {
  return node && node.line ? node.line : 1;
}
