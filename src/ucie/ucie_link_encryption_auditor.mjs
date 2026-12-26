// Enterprise Silicon Die-to-Die UCIe Chiplet Interconnect Link Encryption Auditor
// Static Formal Analysis of Universal Chiplet Interconnect Express (UCIe 1.0 / 1.1 / 2.0) Invariants
// Rule: C-SEC-062 (UCIe Chiplet Link Unencrypted Aperture & Replay Defect)
// CWE-319: Cleartext Transmission of Sensitive Information
// CWE-294: Authentication Bypass by Capture-replay
// CWE-326: Inadequate Encryption Strength
// OWASP: A02:2026 - Cryptographic Failures & A04:2026 - Insecure Design
// Pure Node.js ESM - Zero third-party runtime dependencies

import { walk } from '../core/c_ast_parser.mjs';
import {
  UcieProtocolType,
  UcieLinkFindingType,
  UCIE_HARDWARE_CONSTANTS,
} from './ucie_types.mjs';

const UCIE_CONTEXT_PATTERN =
  /\b(ucie|chiplet|die_to_die|d2d|flit|flit_seq|interconnect|aperture|link_encryption|d2d_adapter|raw_flit)\b/i;

const UCIE_TRANSMIT_CALLS = new Set([
  'ucie_send_flit',
  'ucie_raw_transmit',
  'd2d_stream_send',
  'chiplet_tx_packet',
  'ucie_forward_flit',
  'ucie_transmit_flit',
  'd2d_send_raw',
  'ucie_write_flit',
  'chiplet_send_data',
]);

const UCIE_RECEIVE_CALLS = new Set([
  'ucie_receive_flit',
  'd2d_read_flit',
  'ucie_ingress_flit',
  'd2d_poll_rx',
  'chiplet_rx_packet',
  'ucie_read_flit',
  'd2d_receive_stream',
]);

const UCIE_ENCRYPTION_ENABLE_CALLS = new Set([
  'd2d_enable_link_encryption',
  'ucie_set_encryption',
  'enable_link_encryption',
  'ucie_enable_sec',
  'ucie_init_link_security',
  'd2d_setup_aes_gcm',
  'ucie_link_encrypt_enable',
]);

const UCIE_MAC_VERIFY_CALLS = new Set([
  'ucie_flit_mac_verify',
  'd2d_check_mac',
  'ucie_verify_auth_tag',
  'gcm_verify_tag',
  'd2d_verify_tag',
  'ucie_authenticate_flit',
  'd2d_validate_flit_mac',
]);

const UCIE_KEY_ROLLOVER_CALLS = new Set([
  'ucie_key_epoch_rollover',
  'd2d_rotate_epoch',
  'ucie_rotate_key',
  'epoch_rollover',
  'd2d_advance_key_epoch',
  'ucie_rekey_link',
]);

const UCIE_REPLAY_CHECK_CALLS = new Set([
  'check_replay_window',
  'ucie_check_replay',
  'd2d_verify_seq_window',
  'is_replay_packet',
  'verify_flit_sequence',
  'd2d_check_sequence',
]);

function stripComments(code) {
  return String(code || '')
    .replace(/\/\*[\s\S]*?\*\//g, '')
    .replace(/\/\/.*$/gm, '');
}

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

function getCalleeName(callNode) {
  if (!callNode || !callNode.callee) return '';
  return callNode.callee.name || exprToString(callNode.callee);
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

export class UcieLinkEncryptionAuditor {
  constructor(options = {}) {
    this.options = options;
  }

  /**
   * Audit C/C++ AST and raw code for UCIe link encryption defects (C-SEC-062).
   * @param {object} ast
   * @param {string} filePath
   * @param {object} context
   * @returns {{ findings: object[], summary: object }}
   */
  auditLinkEncryptionAst(ast, filePath = 'anonymous.c', context = {}) {
    const findings = [];
    const source = context.source || context.preprocessedSource || context.sourceCode || (ast && ast.rawSource) || '';
    const lines = context.lines || (source ? source.split(/\r?\n/) : []);

    let isUcieRelevant = UCIE_CONTEXT_PATTERN.test(filePath) || UCIE_CONTEXT_PATTERN.test(source);

    if (!isUcieRelevant && ast) {
      walkTree(ast, (node) => {
        if (node.type === 'CallExpression') {
          const callee = getCalleeName(node).toLowerCase();
          if (
            UCIE_TRANSMIT_CALLS.has(callee) ||
            UCIE_RECEIVE_CALLS.has(callee) ||
            callee.startsWith('ucie_') ||
            callee.startsWith('d2d_')
          ) {
            isUcieRelevant = true;
          }
        }
      });
    }

    if (!isUcieRelevant) {
      return {
        findings: [],
        summary: {
          totalViolations: 0,
          unencryptedTransmits: 0,
          epochRolloverExhaustions: 0,
          replayOmissions: 0,
          macVerificationBypasses: 0,
          ucieLinkAudited: false,
        },
      };
    }

    const functions = [];
    if (ast && ast.body) {
      walkTree(ast, (node) => {
        if (node.type === 'FunctionDeclaration' || node.type === 'FunctionDefinition') {
          functions.push(node);
        }
      });
    }

    let unencryptedTransmits = 0;
    let epochRolloverExhaustions = 0;
    let replayOmissions = 0;
    let macVerificationBypasses = 0;

    for (let i = 0; i < functions.length; i++) {
      const fn = functions[i];
      const nextFnLine = i + 1 < functions.length ? functions[i + 1].line : undefined;
      const { start: fnStartLine, end: fnEndLine } = computeFunctionLineRange(fn, nextFnLine, lines.length);
      const fnName = fn.name || (fn.id && fn.id.name) || 'anonymous';
      const fnText = stripComments(lines.slice(Math.max(0, fnStartLine - 1), fnEndLine).join('\n'));

      const fnFindings = this._auditFunctionScope(fn, fnName, filePath, fnText, fnStartLine);
      for (const f of fnFindings) {
        findings.push(f);
        if (f.findingType === UcieLinkFindingType.UNENCRYPTED_APERTURE_TRANSMIT) {
          unencryptedTransmits++;
        } else if (f.findingType === UcieLinkFindingType.KEY_EPOCH_ROLLOVER_EXHAUSTION) {
          epochRolloverExhaustions++;
        } else if (f.findingType === UcieLinkFindingType.REPLAY_COUNTER_CHECK_OMISSION) {
          replayOmissions++;
        } else if (f.findingType === UcieLinkFindingType.FLIT_MAC_VERIFICATION_BYPASS) {
          macVerificationBypasses++;
        }
      }
    }

    return {
      findings,
      summary: {
        totalViolations: findings.length,
        unencryptedTransmits,
        epochRolloverExhaustions,
        replayOmissions,
        macVerificationBypasses,
        ucieLinkAudited: true,
      },
    };
  }

  _auditFunctionScope(fnNode, fnName, filePath, fnText, fnStartLine) {
    const findings = [];
    let hasEncryptionEnabled = false;
    let hasMacVerification = false;
    let hasEpochRolloverCheck = false;
    let hasReplayCheck = false;

    const transmitCalls = [];
    const receiveCalls = [];
    const counterIncrements = [];

    walkTree(fnNode, (node) => {
      if (node.type === 'CallExpression') {
        const callee = getCalleeName(node).toLowerCase();
        if (UCIE_ENCRYPTION_ENABLE_CALLS.has(callee)) {
          hasEncryptionEnabled = true;
        }
        if (UCIE_MAC_VERIFY_CALLS.has(callee)) {
          hasMacVerification = true;
        }
        if (UCIE_KEY_ROLLOVER_CALLS.has(callee)) {
          hasEpochRolloverCheck = true;
        }
        if (UCIE_REPLAY_CHECK_CALLS.has(callee)) {
          hasReplayCheck = true;
        }
        if (UCIE_TRANSMIT_CALLS.has(callee)) {
          transmitCalls.push({ node, callee });
        }
        if (UCIE_RECEIVE_CALLS.has(callee)) {
          receiveCalls.push({ node, callee });
        }
      }

      if (node.type === 'UpdateExpression') {
        const argStr = exprToString(node.argument);
        if (
          /^(flit_seq_num|flit_counter|seq_num|tx_seq|iv_counter|counter|seq)$/i.test(argStr) ||
          argStr.includes('seq') ||
          argStr.includes('counter')
        ) {
          counterIncrements.push({ node, varName: argStr });
        }
      }

      if (node.type === 'AssignmentExpression') {
        const leftStr = exprToString(node.left);
        if (
          /^(flit_seq_num|flit_counter|seq_num|tx_seq|iv_counter|counter|seq)$/i.test(leftStr) ||
          leftStr.includes('seq') ||
          leftStr.includes('counter')
        ) {
          if (node.operator === '+=' || exprToString(node.right).includes('+')) {
            counterIncrements.push({ node, varName: leftStr });
          }
        }
      }

      if (node.type === 'BinaryExpression') {
        const expr = `${exprToString(node.left)} ${node.operator} ${exprToString(node.right)}`;
        if (
          /UCIE_MAX_FLIT_SEQ|0xffffff00|MAX_SEQ|rollover_threshold|0xFFFFFF00/i.test(expr) ||
          ((node.operator === '<' || node.operator === '<=' || node.operator === '>' || node.operator === '>=') &&
            /seq|counter|flit/i.test(expr))
        ) {
          hasEpochRolloverCheck = true;
        }
        if (/expected_seq|seq_window|window_base|replay/i.test(expr)) {
          hasReplayCheck = true;
        }
      }
    });

    if (
      /d2d_enable_link_encryption|ucie_set_encryption|AES_GCM_256|UCIE_AES_GCM_256|UCIE_LINK_ENCRYPTED|enable_link_encryption/i.test(fnText)
    ) {
      hasEncryptionEnabled = true;
    }
    if (/ucie_flit_mac_verify|d2d_check_mac|gcm_verify_tag|d2d_verify_tag/i.test(fnText)) {
      hasMacVerification = true;
    }
    if (/ucie_key_epoch_rollover|d2d_rotate_epoch|UCIE_MAX_FLIT_SEQ|MAX_FLIT_SEQ|epoch_rollover|0xFFFFFF00/i.test(fnText)) {
      hasEpochRolloverCheck = true;
    }
    if (/check_replay_window|ucie_check_replay|expected_seq|is_replay_packet/i.test(fnText)) {
      hasReplayCheck = true;
    }

    // 1. Audit Transmits for link encryption
    for (const tx of transmitCalls) {
      const rawArgs = tx.node.args || tx.node.arguments || [];
      const callArgs = rawArgs.map((a) => exprToString(a));
      const hasUnencryptedFlag = callArgs.some((arg) =>
        /RAW_UNENCRYPTED|UCIE_SEC_DISABLED|UNENCRYPTED|^0$|^false$/i.test(arg)
      );

      if (!hasEncryptionEnabled || hasUnencryptedFlag) {
        findings.push({
          ruleId: 'C-SEC-062',
          title: 'UCIe Chiplet Link Unencrypted Aperture Transmit Defect',
          message: `Function '${fnName}' transmits flits across UCIe die-to-die interconnect via '${tx.callee}' without verified AES-GCM-256 link encryption enabled or with unencrypted aperture flag.`,
          severity: 'HIGH',
          findingType: UcieLinkFindingType.UNENCRYPTED_APERTURE_TRANSMIT,
          line: tx.node.line || fnStartLine || 1,
          column: tx.node.column || 1,
          file: filePath,
          cwe: 'CWE-319',
          owasp: 'A02:2026 - Cryptographic Failures',
          cvss: {
            score: 8.8,
            severity: 'HIGH',
            vector: 'CVSS:3.1/AV:L/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:N',
          },
          function: fnName,
          symbol: tx.callee,
        });
      }
    }

    // 2. Audit Sequence Counter / IV Rollover Exhaustion
    if (counterIncrements.length > 0 && !hasEpochRolloverCheck) {
      const inc = counterIncrements[0];
      findings.push({
        ruleId: 'C-SEC-062',
        title: 'UCIe Flit Sequence Counter & Key Epoch Rollover Exhaustion',
        message: `Function '${fnName}' advances flit sequence/IV counter '${inc.varName}' without verifying rollover threshold (e.g. UCIE_MAX_FLIT_SEQ) or invoking key epoch rollover (CWE-326, CWE-294).`,
        severity: 'HIGH',
        findingType: UcieLinkFindingType.KEY_EPOCH_ROLLOVER_EXHAUSTION,
        line: inc.node.line || fnStartLine || 1,
        column: inc.node.column || 1,
        file: filePath,
        cwe: 'CWE-326',
        owasp: 'A02:2026 - Cryptographic Failures',
        cvss: {
          score: 8.5,
          severity: 'HIGH',
          vector: 'CVSS:3.1/AV:L/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:N',
        },
        function: fnName,
        symbol: inc.varName,
      });
    }

    // 3. Audit Flit Ingress for Replay Window & MAC Verification
    for (const rx of receiveCalls) {
      if (!hasMacVerification) {
        findings.push({
          ruleId: 'C-SEC-062',
          title: 'UCIe Ingress Flit MAC Authentication Bypass',
          message: `Function '${fnName}' processes incoming UCIe flit via '${rx.callee}' without invoking flit MAC authentication tag verification (e.g. ucie_flit_mac_verify) (CWE-294).`,
          severity: 'HIGH',
          findingType: UcieLinkFindingType.FLIT_MAC_VERIFICATION_BYPASS,
          line: rx.node.line || fnStartLine || 1,
          column: rx.node.column || 1,
          file: filePath,
          cwe: 'CWE-294',
          owasp: 'A02:2026 - Cryptographic Failures',
          cvss: {
            score: 8.8,
            severity: 'HIGH',
            vector: 'CVSS:3.1/AV:L/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:N',
          },
          function: fnName,
          symbol: rx.callee,
        });
      }
      if (!hasReplayCheck) {
        findings.push({
          ruleId: 'C-SEC-062',
          title: 'UCIe Ingress Flit Replay Sequence Window Check Omission',
          message: `Function '${fnName}' ingests UCIe flits without verifying monotonic packet sequence counter against sliding replay window (CWE-294).`,
          severity: 'HIGH',
          findingType: UcieLinkFindingType.REPLAY_COUNTER_CHECK_OMISSION,
          line: rx.node.line || fnStartLine || 1,
          column: rx.node.column || 1,
          file: filePath,
          cwe: 'CWE-294',
          owasp: 'A02:2026 - Cryptographic Failures',
          cvss: {
            score: 8.2,
            severity: 'HIGH',
            vector: 'CVSS:3.1/AV:L/AC:L/PR:N/UI:N/S:C/C:N/I:H/A:N',
          },
          function: fnName,
          symbol: rx.callee,
        });
      }
    }

    return findings;
  }
}
