// Enterprise QKD Information Reconciliation & Syndrome Auditor
// Static Analysis of Cascade, Winnow, and LDPC Reconciliation Protocols
// CWE-200: Information Exposure
// CWE-327: Use of a Broken or Risky Cryptographic Algorithm
// CWE-190: Integer Overflow or Wraparound
// CWE-208: Observable Timing Discrepancy
// OWASP: A02:2026 - Cryptographic Failures & A04:2026 - Insecure Design
// Pure Node.js ESM - Zero third-party runtime dependencies

import { walk } from '../core/c_ast_parser.mjs';

/**
 * QKD Information Reconciliation Finding Types.
 */
export const QkdReconciliationFindingType = {
  QKD_RECONCILIATION_UNTRACKED_LEAKAGE: 'QKD_RECONCILIATION_UNTRACKED_LEAKAGE',
  QKD_RECONCILIATION_SYNDROME_OVERFLOW: 'QKD_RECONCILIATION_SYNDROME_OVERFLOW',
  QKD_RECONCILIATION_UNBOUNDED_CASCADE_LOOP: 'QKD_RECONCILIATION_UNBOUNDED_CASCADE_LOOP',
  QKD_RECONCILIATION_NON_CONSTANT_TIME_SYNDROME: 'QKD_RECONCILIATION_NON_CONSTANT_TIME_SYNDROME',
};

const RECONCILIATION_CONTEXT_PATTERNS = /cascade|ldpc|winnow|reconciliation|syndrome|parity_exchange|biconf|error_correct|sifted_key/i;
const CASCADE_PATTERNS = /cascade|block_parity|exchange_parity|sub_block|biconf|correct_block/i;
const LDPC_PATTERNS = /ldpc|parity_check_matrix|syndrome_decode|belief_propagation|tanner_graph/i;
const SYNDROME_SEND_PATTERNS = /send_syndrome|exchange_parity|publish_parity|transmit_syndrome|send_block_parity|reveal_parity|disclose_parity/i;
const LEAK_TRACK_PATTERNS = /leak_ir|leak_bits|disclosed_bits|leakage|tracked_leak|account_leakage|syndrome_bits_leaked|record_leakage/i;
const CONSTANT_TIME_PATTERNS = /constant_time_memcmp|crypto_memcmp|sodium_memcmp|timingsafe_bcmp|xor_accum/i;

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
  if (node.type === 'CastExpression') {
    return exprToString(node.expression);
  }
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

export class QkdReconciliationAuditor {
  constructor(options = {}) {
    this.options = options;
  }

  detectReconciliationScheme(ast, sourceText = '') {
    if (LDPC_PATTERNS.test(sourceText)) return 'LDPC';
    if (CASCADE_PATTERNS.test(sourceText)) return 'CASCADE';
    if (RECONCILIATION_CONTEXT_PATTERNS.test(sourceText)) return 'GENERIC_RECONCILIATION';
    return null;
  }

  auditReconciliationAst(ast, filePath = 'anonymous.c', context = {}) {
    const findings = [];
    const summary = {
      reconciliationDetected: false,
      reconciliationScheme: null,
      totalViolations: 0,
      untrackedLeakageViolations: 0,
      syndromeOverflowViolations: 0,
      unboundedLoopViolations: 0,
      timingLeakViolations: 0,
    };

    if (!ast) return { findings, summary };

    const sourceText = context.source || '';
    if (!RECONCILIATION_CONTEXT_PATTERNS.test(sourceText)) {
      return { findings, summary };
    }

    summary.reconciliationDetected = true;
    summary.reconciliationScheme = this.detectReconciliationScheme(ast, sourceText);

    const functions = [];
    walkTree(ast, (node) => {
      if (node.type === 'FunctionDeclaration' || node.type === 'FunctionDefinition') {
        functions.push(node);
      }
    });

    for (const fn of functions) {
      this._auditFunctionForReconciliation(fn, filePath, context, findings, summary);
    }

    summary.totalViolations = findings.length;
    return { findings, summary };
  }

  _auditFunctionForReconciliation(fnNode, filePath, context, findings, summary) {
    const fnName = fnNode.name || '';

    let hasSyndromeSend = false;
    let syndromeSendCallNode = null;
    let hasLeakTracking = false;
    let hasVariableTimeSyndromeCmp = false;
    let syndromeCmpNode = null;
    let hasBlockSizeCalc = false;
    let blockSizeNode = null;
    let hasBlockSizeLimit = false;

    walkTree(fnNode, (node) => {
      // 1. Check for public transmission of syndrome / block parity
      if (node.type === 'CallExpression') {
        const callee = exprToString(node.callee);
        if (SYNDROME_SEND_PATTERNS.test(callee)) {
          hasSyndromeSend = true;
          if (!syndromeSendCallNode) syndromeSendCallNode = node;
        }

        // Check for variable-time memcmp on multi-byte syndromes
        if (/^memcmp$/i.test(callee)) {
          const argStr = (node.args || node.arguments || []).map(exprToString).join(' ');
          if (/syndrome/i.test(argStr)) {
            hasVariableTimeSyndromeCmp = true;
            if (!syndromeCmpNode) syndromeCmpNode = node;
          }
        }
      }

      // Check for leakage tracking (e.g. ctx->leak_ir += 1, leak_bits++, etc.)
      if (node.type === 'AssignmentExpression') {
        const target = exprToString(node.left);
        if (LEAK_TRACK_PATTERNS.test(target)) {
          hasLeakTracking = true;
        }
      }
      if (node.type === 'UpdateExpression') {
        const target = exprToString(node.argument);
        if (LEAK_TRACK_PATTERNS.test(target)) {
          hasLeakTracking = true;
        }
      }

      // Check for dynamic block size calculation (e.g., block_size = 0.73 / qber)
      if (node.type === 'VariableDeclaration') {
        for (const decl of node.declarators || []) {
          const varName = decl.name || '';
          const initStr = exprToString(decl.init);
          if (/block_size|sub_block_len|k1_size/i.test(varName) && (/\bqber\b|0\.73|div/i.test(initStr) || /\//.test(initStr))) {
            hasBlockSizeCalc = true;
            if (!blockSizeNode) blockSizeNode = node;
          }
        }
      }
      if (node.type === 'AssignmentExpression') {
        const left = exprToString(node.left);
        const right = exprToString(node.right);
        if (/block_size|sub_block_len|k1_size/i.test(left) && (/\bqber\b|0\.73|div/i.test(right) || /\//.test(right))) {
          hasBlockSizeCalc = true;
          if (!blockSizeNode) blockSizeNode = node;
        }
      }

      // Check for block size upper/lower bound checks
      if (node.type === 'IfStatement') {
        const testStr = exprToString(node.test);
        if (/block_size|sub_block_len|k1_size/i.test(testStr) && (/>|<|MAX|LIMIT|0/i.test(testStr))) {
          hasBlockSizeLimit = true;
        }
      }

      // 2. Check for unbounded while loops in Cascade / LDPC
      if (node.type === 'WhileStatement') {
        const loopStr = exprToString(node.test);
        const isErrorDriven = /error_count|errors|has_error|1|true/i.test(loopStr);

        if (isErrorDriven && (/cascade|reconcil|ldpc|pass/i.test(fnName))) {
          let hasExplicitBound = false;
          // Inspect loop body for pass/iteration break guards
          walkTree(node.body, (inner) => {
            if (inner.type === 'IfStatement') {
              const ifCond = exprToString(inner.test);
              if (/pass|iter|round|count/i.test(ifCond) && (/>=|MAX|LIMIT/i.test(ifCond))) {
                hasExplicitBound = true;
              }
            }
          });

          if (!hasExplicitBound) {
            const line = node.line || fnNode.line || 1;
            findings.push({
              ruleId: 'C-SEC-048',
              findingType: QkdReconciliationFindingType.QKD_RECONCILIATION_UNBOUNDED_CASCADE_LOOP,
              severity: 'HIGH',
              title: 'Unbounded Cascade/LDPC Error Reconciliation Loop',
              message: `Reconciliation loop in function '${fnName}' iterates on error condition '${loopStr}' without an explicit iteration upper bound limit (MAX_ITER/MAX_PASSES), introducing potential DoS and execution timing side channels.`,
              filePath,
              line,
              column: 0,
              cwe: 'CWE-208: Observable Timing Discrepancy',
              owasp: 'A02:2026 - Cryptographic Failures',
              cvss: {
                score: 7.5,
                severity: 'HIGH',
                vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:H',
              },
            });
            summary.unboundedLoopViolations++;
          }
        }
      }
    });

    // Check if leakage was untracked during public syndrome exchange
    if (hasSyndromeSend && !hasLeakTracking) {
      const line = syndromeSendCallNode?.line || fnNode.line || 1;
      findings.push({
        ruleId: 'C-SEC-048',
        findingType: QkdReconciliationFindingType.QKD_RECONCILIATION_UNTRACKED_LEAKAGE,
        severity: 'HIGH',
        title: 'QKD Information Reconciliation Untracked Public Syndrome Leakage',
        message: `Function '${fnName}' discloses block parity/syndromes over the classical channel via '${exprToString(syndromeSendCallNode?.callee)}' without tracking cumulative leaked bits (Leak_IR). Untracked leakage compromises final key privacy by omitting deduction during privacy amplification.`,
        filePath,
        line,
        column: 0,
        cwe: 'CWE-200: Information Exposure',
        owasp: 'A02:2026 - Cryptographic Failures',
        cvss: {
          score: 8.8,
          severity: 'HIGH',
          vector: 'CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:C/C:H/I:H/A:N',
        },
      });
      summary.untrackedLeakageViolations++;
    }

    // Check if syndrome comparison is variable-time memcmp
    if (hasVariableTimeSyndromeCmp) {
      const line = syndromeCmpNode?.line || fnNode.line || 1;
      findings.push({
        ruleId: 'C-SEC-048',
        findingType: QkdReconciliationFindingType.QKD_RECONCILIATION_NON_CONSTANT_TIME_SYNDROME,
        severity: 'MEDIUM',
        title: 'Non-Constant-Time Reconciliation Syndrome Comparison',
        message: `Function '${fnName}' compares error correction syndromes using variable-time memcmp, creating observable timing oracles that leak parity discrepancies to an eavesdropper.`,
        filePath,
        line,
        column: 0,
        cwe: 'CWE-208: Observable Timing Discrepancy',
        owasp: 'A02:2026 - Cryptographic Failures',
        cvss: {
          score: 6.5,
          severity: 'MEDIUM',
          vector: 'CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N',
        },
      });
      summary.timingLeakViolations++;
    }

    // Check for unchecked block size in Cascade
    if (hasBlockSizeCalc && !hasBlockSizeLimit) {
      const line = blockSizeNode?.line || fnNode.line || 1;
      findings.push({
        ruleId: 'C-SEC-048',
        findingType: QkdReconciliationFindingType.QKD_RECONCILIATION_SYNDROME_OVERFLOW,
        severity: 'HIGH',
        title: 'Unchecked Cascade Block Size Partitioning / Overflow Hazard',
        message: `Cascade reconciliation in '${fnName}' computes dynamic block size without asserting upper and lower bounds (0 < block_size <= MAX_BLOCK_SIZE), exposing syndrome buffers to out-of-bounds indexing or division-by-zero crashes.`,
        filePath,
        line,
        column: 0,
        cwe: 'CWE-190: Integer Overflow or Wraparound',
        owasp: 'A04:2026 - Insecure Design',
        cvss: {
          score: 7.5,
          severity: 'HIGH',
          vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H',
        },
      });
      summary.syndromeOverflowViolations++;
    }
  }
}
