// Enterprise QKD Privacy Amplification & Toeplitz Hash Matrix Auditor
// Static Analysis of Universal Hashing, Leftover Hash Lemma, and Seed Entropy Bounds
// CWE-338: Use of Cryptographically Weak Pseudo-Random Number Generator
// CWE-226: Sensitive Information in Resource Not Cleared Before Reuse
// CWE-327: Use of a Broken or Risky Cryptographic Algorithm
// CWE-326: Inadequate Encryption Strength
// OWASP: A02:2026 - Cryptographic Failures & A04:2026 - Insecure Design
// Pure Node.js ESM - Zero third-party runtime dependencies

import { walk } from '../core/c_ast_parser.mjs';

/**
 * Privacy Amplification Finding Types.
 */
export const PrivacyAmplificationFindingType = {
  QKD_TOEPLITZ_INSECURE_SEED_ENTROPY: 'QKD_TOEPLITZ_INSECURE_SEED_ENTROPY',
  QKD_PRIVACY_AMPLIFICATION_COMPRESSION_DEFECT: 'QKD_PRIVACY_AMPLIFICATION_COMPRESSION_DEFECT',
  QKD_TOEPLITZ_KEY_BUFFER_UNWIPED: 'QKD_TOEPLITZ_KEY_BUFFER_UNWIPED',
};

const PRIVACY_AMPLIF_PATTERNS = /privacy_amplif|toeplitz|universal_hash|leftover_hash|extract_secure_key|compress_key|hash_matrix/i;
const INSECURE_PRNG_PATTERNS = /^(?:rand|srand|drand48|random|lrand48)$/i;
const SECURE_ENTROPY_PATTERNS = /rand_bytes|getrandom|qrng|crypto_rand|urandom|openssl_rand/i;
const LEAK_DEDUCTION_PATTERNS = /leak_ir|leak_bits|reconcil|h_qber|eve_info|delta_sec|security_param/i;
const ZEROIZE_PATTERNS = /memset_s|explicit_bzero|zeroize|wipe_memory/i;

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

export class PrivacyAmplificationAuditor {
  constructor(options = {}) {
    this.options = options;
  }

  detectPrivacyAmplification(ast, sourceText = '') {
    return PRIVACY_AMPLIF_PATTERNS.test(sourceText);
  }

  auditPrivacyAmplificationAst(ast, filePath = 'anonymous.c', context = {}) {
    const findings = [];
    const summary = {
      privacyAmplificationDetected: false,
      totalViolations: 0,
      insecureSeedViolations: 0,
      compressionDefectViolations: 0,
      bufferUnwipedViolations: 0,
    };

    if (!ast) return { findings, summary };

    const sourceText = context.source || '';
    if (!PRIVACY_AMPLIF_PATTERNS.test(sourceText)) {
      return { findings, summary };
    }

    summary.privacyAmplificationDetected = true;

    const functions = [];
    walkTree(ast, (node) => {
      if (node.type === 'FunctionDeclaration' || node.type === 'FunctionDefinition') {
        functions.push(node);
      }
    });

    for (const fn of functions) {
      this._auditFunctionForPrivacyAmplification(fn, filePath, context, findings, summary);
    }

    summary.totalViolations = findings.length;
    return { findings, summary };
  }

  _auditFunctionForPrivacyAmplification(fnNode, filePath, context, findings, summary) {
    const fnName = fnNode.name || '';
    const isPaFn = PRIVACY_AMPLIF_PATTERNS.test(fnName);

    let hasInsecurePrng = false;
    let insecurePrngNode = null;
    let hasSeedUsage = false;

    let hasOutputLenCalc = false;
    let hasLeakDeduction = false;
    let outputLenNode = null;

    let hasRawKeyParam = false;
    let hasZeroizeWipe = false;

    // Check parameters for sifted_key / raw_key or seed
    const params = fnNode.params || fnNode.parameters || [];
    for (const param of params) {
      const pName = param.name || exprToString(param);
      if (/sifted_key|raw_key|uncompressed_key/i.test(pName)) {
        hasRawKeyParam = true;
      }
      if (/toeplitz_seed|seed/i.test(pName)) {
        hasSeedUsage = true;
      }
    }

    walkTree(fnNode, (node) => {
      // 1. Insecure PRNG usage for Toeplitz seed
      if (node.type === 'CallExpression') {
        const callee = exprToString(node.callee);
        if (INSECURE_PRNG_PATTERNS.test(callee)) {
          hasInsecurePrng = true;
          if (!insecurePrngNode) insecurePrngNode = node;
        }

        // Check for zeroization calls
        if (ZEROIZE_PATTERNS.test(callee)) {
          hasZeroizeWipe = true;
        }
        if (/^memset$/i.test(callee)) {
          const argsStr = (node.args || node.arguments || []).map(exprToString).join(' ');
          if (/sifted_key|raw_key/i.test(argsStr) && /0/.test(argsStr)) {
            hasZeroizeWipe = true;
          }
        }
      }

      // Check for seed identifier
      if (node.type === 'Identifier') {
        if (/toeplitz_seed|seed/i.test(node.name)) {
          hasSeedUsage = true;
        }
      }

      // 2. Output key length calculation (e.g. out_bits = in_bits - leak_ir)
      if (node.type === 'VariableDeclaration') {
        for (const decl of node.declarators || []) {
          const varName = decl.name || '';
          const initStr = exprToString(decl.init);
          if (/out_bits|final_key_len|extracted_len|m_len|comp_len/i.test(varName)) {
            hasOutputLenCalc = true;
            if (!outputLenNode) outputLenNode = decl;
            if (LEAK_DEDUCTION_PATTERNS.test(initStr)) {
              hasLeakDeduction = true;
            }
          }
        }
      }
      if (node.type === 'AssignmentExpression') {
        const left = exprToString(node.left);
        const right = exprToString(node.right);
        if (/out_bits|final_key_len|extracted_len|m_len|comp_len/i.test(left)) {
          hasOutputLenCalc = true;
          if (!outputLenNode) outputLenNode = node;
          if (LEAK_DEDUCTION_PATTERNS.test(right)) {
            hasLeakDeduction = true;
          }
        }
      }
    });

    // Finding 1: Insecure PRNG for Toeplitz Seed
    if (hasInsecurePrng && (hasSeedUsage || isPaFn)) {
      const line = insecurePrngNode?.line || fnNode.line || 1;
      findings.push({
        ruleId: 'C-SEC-049',
        findingType: PrivacyAmplificationFindingType.QKD_TOEPLITZ_INSECURE_SEED_ENTROPY,
        severity: 'CRITICAL',
        title: 'QKD Toeplitz Matrix Seed Generated via Weak PRNG',
        message: `Function '${fnName}' generates the Toeplitz hash matrix seed using weak pseudo-random function '${exprToString(insecurePrngNode?.callee)}'. Toeplitz privacy amplification mandates cryptographically secure or QRNG quantum entropy; predictable seeds destroy universal 2-hashing secrecy.`,
        filePath,
        line,
        column: 0,
        cwe: 'CWE-338: Use of Cryptographically Weak Pseudo-Random Number Generator',
        owasp: 'A02:2026 - Cryptographic Failures',
        cvss: {
          score: 9.1,
          severity: 'CRITICAL',
          vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:N',
        },
      });
      summary.insecureSeedViolations++;
    }

    // Finding 2: Compression Ratio Defect (Leftover Hash Lemma Bound Omission)
    if (hasOutputLenCalc && !hasLeakDeduction) {
      const line = outputLenNode?.line || fnNode.line || 1;
      findings.push({
        ruleId: 'C-SEC-049',
        findingType: PrivacyAmplificationFindingType.QKD_PRIVACY_AMPLIFICATION_COMPRESSION_DEFECT,
        severity: 'HIGH',
        title: 'Privacy Amplification Compression Defect (Leak_IR Omission)',
        message: `Function '${fnName}' computes final extracted key length without deducting information reconciliation leakage (Leak_IR). Violating Leftover Hash Lemma bounds allows an eavesdropper with partial syndrome knowledge to reconstruct key bits.`,
        filePath,
        line,
        column: 0,
        cwe: 'CWE-326: Inadequate Encryption Strength',
        owasp: 'A02:2026 - Cryptographic Failures',
        cvss: {
          score: 8.5,
          severity: 'HIGH',
          vector: 'CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:C/C:H/I:N/A:N',
        },
      });
      summary.compressionDefectViolations++;
    }

    // Finding 3: Sifted Key Buffer Not Wiped After Privacy Amplification
    if (hasRawKeyParam && !hasZeroizeWipe) {
      const line = fnNode.line || 1;
      findings.push({
        ruleId: 'C-SEC-049',
        findingType: PrivacyAmplificationFindingType.QKD_TOEPLITZ_KEY_BUFFER_UNWIPED,
        severity: 'HIGH',
        title: 'Sifted Raw Key Unwiped After Privacy Amplification',
        message: `Function '${fnName}' completes privacy amplification but fails to zeroize/wipe raw sifted key memory buffer before returning. Residual key remnants in memory allow memory-dump or UAF side-channel extraction.`,
        filePath,
        line,
        column: 0,
        cwe: 'CWE-226: Sensitive Information in Resource Not Cleared Before Reuse',
        owasp: 'A02:2026 - Cryptographic Failures',
        cvss: {
          score: 7.9,
          severity: 'HIGH',
          vector: 'CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N',
        },
      });
      summary.bufferUnwipedViolations++;
    }
  }
}
