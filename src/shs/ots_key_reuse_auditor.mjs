// Enterprise Stateful Hash-Based Signature (LMS/XMSS) Subsystem: OTS Key Reuse & Counter Exhaustion Auditor
// Static Formal Analysis of RFC 8554 (LMS/HSS) and RFC 8391 (XMSS/XMSS-MT) Signature Routines
// CWE-326: Inadequate Encryption Strength (Catastrophic OTS Key Reuse)
// CWE-294: Authentication Bypass by Capture-replay
// CWE-1188: Insecure Default Initialization of Resource
// CWE-754: Improper Check for Unusual or Exceptional Conditions
// OWASP: A02:2026 - Cryptographic Failures & A04:2026 - Insecure Design
// Pure Node.js ESM - Zero third-party runtime dependencies

import { walk } from '../core/c_ast_parser.mjs';
import {
  ShsSchemeType,
  OtsReuseFindingType,
  RFC8554_LMS_PARAMETERS,
  RFC8391_XMSS_PARAMETERS,
} from './shs_types.mjs';

const SHS_SIGN_FUNCS = new Set([
  'lms_sign',
  'lms_sign_message',
  'hss_sign',
  'hss_sign_message',
  'lm_ots_sign',
  'lmots_sign',
  'xmss_sign',
  'xmss_sign_message',
  'xmssmt_sign',
  'xmss_core_sign',
  'wots_sign',
  'wots_sign_message',
  'stateful_hash_sign',
  'shs_sign',
]);

const SHS_CONTEXT_PATTERN =
  /lms|hss|xmss|wots|lm_ots|lmots|stateful_hash|ots_key|leaf_idx|ots_idx/i;

function walkTree(node, callback) {
  walk(node, {
    enter(child) {
      if (child && child.type) {
        callback(child);
      }
    },
  });
}

function computeFunctionLineRange(fn, nextFnStartLine, totalLines) {
  const start = fn.line || 1;
  if (fn.endLine) return { start, end: fn.endLine };
  let maxLine = start;
  walkTree(fn, (child) => {
    if (child.line && child.line > maxLine) {
      maxLine = child.line;
    }
  });
  const boundedByNext = nextFnStartLine ? Math.min(nextFnStartLine - 1, maxLine + 3) : maxLine + 3;
  const end = totalLines > 0 ? Math.min(totalLines, Math.max(start, boundedByNext)) : Math.max(start, maxLine);
  return { start, end };
}

function exprToString(node) {
  if (!node) return '';
  if (typeof node === 'string') return node;
  if (node.type === 'Identifier') return node.name || '';
  if (node.type === 'Literal') return String(node.value !== undefined ? node.value : '');
  if (node.type === 'BinaryExpression') {
    return `${exprToString(node.left)} ${node.operator || ''} ${exprToString(node.right)}`;
  }
  if (node.type === 'AssignmentExpression') {
    return `${exprToString(node.left)} ${node.operator || '='} ${exprToString(node.right)}`;
  }
  if (node.type === 'CallExpression') {
    const callee = node.callee ? (node.callee.name || exprToString(node.callee)) : '';
    const rawArgs = node.args || node.arguments || [];
    const args = rawArgs.map(exprToString).join(', ');
    return `${callee}(${args})`;
  }
  if (node.type === 'MemberExpression') {
    const op = node.pointerDeref ? '->' : '.';
    return `${exprToString(node.object)}${op}${exprToString(node.property)}`;
  }
  if (node.type === 'ArrayAccessExpression') {
    return `${exprToString(node.object)}[${exprToString(node.index)}]`;
  }
  if (node.type === 'UnaryExpression') {
    return `${node.operator || ''}${exprToString(node.argument)}`;
  }
  if (node.type === 'UpdateExpression') {
    const argStr = exprToString(node.argument);
    return node.prefix ? `${node.operator || ''}${argStr}` : `${argStr}${node.operator || ''}`;
  }
  if (node.type === 'CastExpression') {
    return `(${node.targetType || ''})${exprToString(node.expression)}`;
  }
  return '';
}

export class OtsKeyReuseAuditor {
  constructor(options = {}) {
    this.options = options;
  }

  detectShsScheme(ast, sourceText = '') {
    const text = sourceText || '';
    if (/\b(hss_sign|hss_key|hss_level|hss_private_key)\b/i.test(text)) return ShsSchemeType.HSS;
    if (/\b(xmssmt_sign|xmss_mt|xmssmt_core_sign)\b/i.test(text)) return ShsSchemeType.XMSS_MT;
    if (/\b(xmss_sign|wots_sign|xmss_key|xmss_private_key|wots_pk)\b/i.test(text)) return ShsSchemeType.XMSS;
    if (/\b(lms_sign|lm_ots_sign|lmots_sign|lms_key|lms_private_key)\b/i.test(text)) return ShsSchemeType.LMS;
    return null;
  }

  auditOtsReuseAst(ast, filePath = 'anonymous.c', context = {}) {
    const findings = [];
    const sourceText = context.source || '';
    const lines = context.lines || sourceText.split(/\r?\n/);
    const detectedScheme = this.detectShsScheme(ast, sourceText);

    let otsKeyReuseViolations = 0;
    let counterExhaustionViolations = 0;
    let parameterMismatchViolations = 0;
    let staticSigningIndexViolations = 0;

    if (!ast) {
      return {
        findings,
        summary: {
          shsAudited: false,
          detectedScheme: detectedScheme || 'UNKNOWN',
          otsKeyReuseViolations: 0,
          counterExhaustionViolations: 0,
          parameterMismatchViolations: 0,
          staticSigningIndexViolations: 0,
        },
      };
    }

    const functions = [];
    walkTree(ast, (node) => {
      if (node.type === 'FunctionDeclaration' || node.type === 'FunctionDefinition') {
        functions.push(node);
      }
    });

    for (let idx = 0; idx < functions.length; idx++) {
      const fn = functions[idx];
      const fnName = fn.name || '';
      const nextFnLine = idx + 1 < functions.length ? functions[idx + 1].line : null;
      const { start: fnStartLine, end: fnEndLine } = computeFunctionLineRange(fn, nextFnLine, lines.length);
      const fnSnippet = lines.slice(Math.max(0, fnStartLine - 1), fnEndLine).join('\n');

      let hasShsSymbol = SHS_SIGN_FUNCS.has(fnName) || SHS_CONTEXT_PATTERN.test(fnName);
      if (!hasShsSymbol) {
        walkTree(fn, (child) => {
          if (child.type === 'CallExpression') {
            const callee = child.callee?.name || exprToString(child.callee);
            if (SHS_SIGN_FUNCS.has(callee) || SHS_CONTEXT_PATTERN.test(callee)) {
              hasShsSymbol = true;
            }
          } else if (child.type === 'Identifier') {
            if (SHS_CONTEXT_PATTERN.test(child.name || '')) {
              hasShsSymbol = true;
            }
          }
        });
      }
      if (!hasShsSymbol && SHS_CONTEXT_PATTERN.test(fnSnippet)) {
        hasShsSymbol = true;
      }

      if (!hasShsSymbol) continue;

      const calls = [];
      const assignments = [];
      const updateExprs = [];
      const ifStatements = [];

      walkTree(fn, (child) => {
        if (child.type === 'CallExpression') calls.push(child);
        else if (child.type === 'AssignmentExpression') assignments.push(child);
        else if (child.type === 'UpdateExpression') updateExprs.push(child);
        else if (child.type === 'IfStatement') ifStatements.push(child);
      });

      // 1. Audit static/constant signing index (SHS_STATIC_SIGNING_INDEX)
      for (const call of calls) {
        const callee = call.callee?.name || exprToString(call.callee);
        if (!SHS_SIGN_FUNCS.has(callee) && !callee.includes('sign')) continue;

        const args = call.args || call.arguments || [];
        for (let i = 0; i < args.length; i++) {
          const arg = args[i];
          const argStr = exprToString(arg).trim();

          if (
            (arg.type === 'Literal' && (arg.value === 0 || arg.value === '0' || typeof arg.value === 'number')) ||
            /^(0|0U|STATIC_INDEX|FIXED_OTS|0x00?)$/i.test(argStr)
          ) {
            if (i >= 2 || /index|ots|leaf|q/i.test(argStr) || i === args.length - 1) {
              staticSigningIndexViolations++;
              otsKeyReuseViolations++;
              findings.push({
                ruleId: 'C-SEC-056',
                findingType: OtsReuseFindingType.SHS_STATIC_SIGNING_INDEX,
                title: 'Stateful Signature Invoked with Constant/Static OTS Index (Catastrophic Key Reuse)',
                message: `Stateful hash-based signature routine '${callee}' is invoked with a static/constant leaf index '${argStr}'. In LMS (RFC 8554) and XMSS (RFC 8391), reusing an OTS leaf index for signing different messages completely destroys signature security, allowing private key reconstruction and arbitrary signature forgery. Ensure the signing index monotonically advances and is validated before use.`,
                filePath,
                line: call.line || fn.line || 1,
                severity: 'CRITICAL',
                cwe: 'CWE-326',
                owasp: 'A02:2026 - Cryptographic Failures',
                cvss: {
                  score: 9.8,
                  severity: 'CRITICAL',
                  vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H',
                },
              });
            }
          }
        }
      }

      // 2. Audit signature counter exhaustion check (SHS_SIGNATURE_COUNTER_EXHAUSTION)
      const hasCounterIncrement =
        updateExprs.some((ue) => /q|index|leaf/i.test(exprToString(ue.argument))) ||
        assignments.some((as) => /q|index|leaf/i.test(exprToString(as.left))) ||
        /\b(key->q\+\+|\+\+key->q|key->index\+\+|\+\+key->index|q\+\+|\+\+q|index\+\+|\+\+index)\b/.test(fnSnippet);

      const hasExhaustionCheck =
        ifStatements.some((ifs) => {
          const testStr = exprToString(ifs.test);
          return (
            /(>=|>)\s*(\(?1(ULL)?\s*<<\s*(h|height|tree_height|key->h)\)?|max_sigs|max_signatures|max_ots|NUM_LEAVES)/i.test(testStr) ||
            /(\(?1(ULL)?\s*<<\s*(h|height|tree_height|key->h)\)?|max_sigs|max_signatures|max_ots)\s*(<=|<)/i.test(testStr) ||
            /LMS_ERR_KEY_EXHAUSTED|XMSS_ERR_KEY_EXHAUSTED|ERR_EXHAUSTED|KEY_EXHAUSTED/i.test(testStr)
          );
        }) ||
        /\b(q\s*>=\s*\(?1(ULL)?\s*<<\s*(h|key->h)\)?|key->q\s*>=\s*\(?1(ULL)?\s*<<\s*(h|key->h)\)?|LMS_ERR_KEY_EXHAUSTED|KEY_EXHAUSTED|is_exhausted)\b/i.test(fnSnippet);

      if (hasCounterIncrement && !hasExhaustionCheck) {
        counterExhaustionViolations++;
        findings.push({
          ruleId: 'C-SEC-056',
          findingType: OtsReuseFindingType.SHS_SIGNATURE_COUNTER_EXHAUSTION,
          title: 'Missing Stateful Signature Tree Capacity & Counter Exhaustion Guard (RFC 8554 Section 5.3)',
          message: `Stateful hash-based signing function '${fnName}' advances signature index 'q' without verifying that q < (1ULL << h). RFC 8554 Section 5.3 and RFC 8391 strictly require the signer to verify that the leaf index has not exhausted the Merkle tree capacity (2^h) prior to OTS key derivation. Allowing q to overflow or exceed 2^h leads to out-of-bounds leaf derivation and catastrophic OTS private key reuse.`,
          filePath,
          line: fn.line || 1,
          severity: 'CRITICAL',
          cwe: 'CWE-754',
          owasp: 'A02:2026 - Cryptographic Failures',
          cvss: {
            score: 9.5,
            severity: 'CRITICAL',
            vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H',
          },
        });
      }

      // 3. Audit Winternitz parameter & tree height mismatches (SHS_PARAMETER_MISMATCH)
      for (const assign of assignments) {
        const leftStr = exprToString(assign.left);
        const rightStr = exprToString(assign.right);

        // Winternitz parameter check: w must be 1, 2, 4, or 8 (RFC 8554 Section 4.1)
        if (/(winternitz|lmots_w|\.w|->w)\b/i.test(leftStr)) {
          const val = parseInt(rightStr, 10);
          if (!isNaN(val) && !RFC8554_LMS_PARAMETERS.validWinternitz.includes(val)) {
            parameterMismatchViolations++;
            findings.push({
              ruleId: 'C-SEC-056',
              findingType: OtsReuseFindingType.SHS_PARAMETER_MISMATCH,
              title: 'Invalid RFC 8554 LM-OTS Winternitz Parameter (w)',
              message: `LM-OTS Winternitz parameter 'w' is set to ${val}. RFC 8554 Section 4.1 mandates w must be strictly in {1, 2, 4, 8}. Unsupported or invalid Winternitz parameters corrupt chain lengths, compromise signature security, and produce invalid signature encodings.`,
              filePath,
              line: assign.line || fn.line || 1,
              severity: 'HIGH',
              cwe: 'CWE-326',
              owasp: 'A02:2026 - Cryptographic Failures',
              cvss: {
                score: 8.5,
                severity: 'HIGH',
                vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N',
              },
            });
          }
        }

        // Tree height check: LMS heights must be 5, 10, 15, 20, 25; XMSS heights must be 10, 16, 20
        if (/(tree_height|lms_h|\.h|->h)\b/i.test(leftStr)) {
          const val = parseInt(rightStr, 10);
          if (!isNaN(val)) {
            const isLmsInvalid = !RFC8554_LMS_PARAMETERS.validHeights.includes(val);
            const isXmssInvalid = !RFC8391_XMSS_PARAMETERS.validHeights.includes(val);
            if (isLmsInvalid && isXmssInvalid) {
              parameterMismatchViolations++;
              findings.push({
                ruleId: 'C-SEC-056',
                findingType: OtsReuseFindingType.SHS_PARAMETER_MISMATCH,
                title: 'Invalid Stateful Hash-Based Signature Tree Height (h)',
                message: `Merkle tree height 'h' is set to ${val}. RFC 8554 mandates h in {5, 10, 15, 20, 25} for LMS, and RFC 8391 mandates h in {10, 16, 20} for XMSS. Non-standard tree heights cause out-of-spec tree traversal, leaf exhaustion, and broken interoperability.`,
                filePath,
                line: assign.line || fn.line || 1,
                severity: 'HIGH',
                cwe: 'CWE-326',
                owasp: 'A02:2026 - Cryptographic Failures',
                cvss: {
                  score: 8.5,
                  severity: 'HIGH',
                  vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N',
                },
              });
            }
          }
        }
      }
    }

    return {
      findings,
      summary: {
        shsAudited: true,
        detectedScheme: detectedScheme || 'GENERIC_SHS',
        totalOtsViolations: findings.length,
        otsKeyReuseViolations,
        counterExhaustionViolations,
        parameterMismatchViolations,
        staticSigningIndexViolations,
      },
    };
  }
}
