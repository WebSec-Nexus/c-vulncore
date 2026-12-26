// Enterprise Hardware Root-of-Trust (RoT) Subsystem: SPI/I3C Bus Cryptographic Interceptor Auditor
// Static Analysis of Unencrypted RoT Bus Transfers, Missing Frame MAC/Length Checks, Command Replay & Physical Tamper Handling
// CWE-319: Cleartext Transmission of Sensitive Information
// CWE-345: Insufficient Verification of Data Authenticity
// CWE-294: Authentication Bypass by Capture-replay
// CWE-354: Improper Validation of Integrity Check Value
// OWASP: A02:2026 - Cryptographic Failures & A04:2026 - Insecure Design
// Pure Node.js ESM - Zero third-party runtime dependencies

import { walk } from '../core/c_ast_parser.mjs';

/**
 * Supported Hardware Root-of-Trust Bus Protocols.
 */
export const BusProtocolType = {
  SPI: 'SPI',
  I3C: 'I3C',
  ESPI: 'ESPI',
  MCTP_SPDM: 'MCTP_SPDM',
  GENERIC_BUS: 'GENERIC_BUS',
};

/**
 * Hardware Bus Cryptographic Finding Types (C-SEC-054).
 */
export const BusCryptoFindingType = {
  ROT_UNENCRYPTED_BUS_TRANSFER: 'ROT_UNENCRYPTED_BUS_TRANSFER',
  ROT_MISSING_BUS_HMAC_AUTH: 'ROT_MISSING_BUS_HMAC_AUTH',
  ROT_BUS_COMMAND_REPLAY: 'ROT_BUS_COMMAND_REPLAY',
  ROT_PHYSICAL_TAMPER_UNCHECKED: 'ROT_PHYSICAL_TAMPER_UNCHECKED',
};

const BUS_TX_FUNCS = new Set([
  'spi_sync',
  'spi_write_then_read',
  'spi_transfer',
  'spi_send_frame',
  'i3c_device_do_priv_xfers',
  'i3c_master_send_ccc',
  'tpm_tis_spi_transfer',
  'mctp_i3c_tx',
  'espi_oob_tx',
]);

const BUS_RX_FUNCS = new Set([
  'spi_rx',
  'spi_recv_frame',
  'i3c_rx',
  'i3c_recv_frame',
  'rot_recv_frame',
  'rot_mailbox_recv',
  'tpm_tis_spi_recv',
  'mctp_i3c_rx',
  'spdm_recv_frame',
]);

const BUS_PRIV_DISPATCH_FUNCS = new Set([
  'rot_dispatch_cmd',
  'rot_unlock',
  'rot_provision_key',
  'rot_fw_update',
  'i3c_cmd_dispatch',
  'spi_cmd_handler',
]);

const PHYSICAL_TRANSFER_FUNCS = new Set([
  'spi_sync',
  'i3c_device_do_priv_xfers',
  'spi_transfer',
  'spi_write_then_read',
  'tpm_tis_spi_transfer',
  'i3c_master_send_ccc',
  'spi_dma_transfer',
  'i3c_dma_transfer',
]);

const BUS_CONTEXT_FUNC_NAME_PATTERN =
  /spi|i3c|espi|mctp|spdm|rot_|tpm_tis_spi|bus_xfer|bus_frame|rot_mailbox/i;
const BUS_HARDWARE_IDENT_PATTERN =
  /\b(ROT_TAMPER_STS|TPM_STS|I3C_ERR|spi_status|spi_message|spi_transfer|i3c_priv_xfer|spi_device|i3c_device|espi_oob|mctp_i3c|spdm_secured_message)\b/;

const SENSITIVE_DATA_PATTERN =
  /key|secret|seed|unseal|credential|token|cert_priv|auth|tpm2?_cc_unseal/i;
const NON_SECRET_KEY_EXCLUSION = /^(pub_?key|public_key)$/i;

const BUS_ENCRYPTION_PATTERN =
  /\b(TPMA_SESSION_ENCRYPT|TPMA_SESSION_DECRYPT|spdm_secured_message|spdm_encrypt|aead_encrypt|aes_gcm_seal|aes_gcm_encrypt|chacha20_poly1305)\b/i;

const FRAME_AUTH_VERIFY_PATTERN =
  /\b(hmac_verify|aead_decrypt|aes_gcm_verify|spdm_verify_mac|crc32c_verify|verify_frame_hmac|const_time_memeq|hmac_sha256_verify)\b/i;

const ANTI_REPLAY_CALL_PATTERN =
  /\b(anti_replay|nonce_verify|verify_nonce|replay_window|check_replay|update_monotone_counter)\b/i;
const ANTI_REPLAY_VAR_PATTERN =
  /\b(seq_num|anti_replay|nonce_verify|rollback_ctr|replay_window|monotone_counter|last_seq|expected_seq)\b/i;

const TAMPER_OR_STATUS_IDENT_PATTERN =
  /\b(ROT_TAMPER_STS|TPM_STS|I3C_ERR|spi_status|tamper_sts|bus_err)\b/;

const BUFFER_SCRUB_PATTERN =
  /\b(memset_s|memzero_explicit|explicit_bzero|OPENSSL_cleanse|sodium_memzero|secure_zero)\b/;

const PHYSICAL_PRIMITIVE_IDENT_PATTERN =
  /\b(cs_assert|cs_deassert|cs_gpio|chip_select|tx_fifo|rx_fifo|dma_buf|dma_tx|dma_rx|fifo_buf)\b/i;

const DMA_SCRATCH_DECL_PATTERN =
  /\b(dma_?buf|dma_tx|dma_rx|scratch|bounce|fifo_buf|tx_dma|rx_dma)\b/i;

function stripComment(str) {
  return (str || '').replace(/\/\/.*|\/\*[\s\S]*?\*\//g, '');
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
  if (node.type === 'SizeofExpression') {
    const argStr = node.argument ? (node.argument.value || exprToString(node.argument)) : '';
    return `sizeof(${argStr})`;
  }
  if (node.type === 'InitializerList') {
    return `{${(node.elements || []).map(exprToString).join(', ')}}`;
  }
  if (node.type === 'ScopeResolutionExpression') {
    return node.name || `${exprToString(node.qualifier)}::${exprToString(node.member)}`;
  }
  return '';
}

function extractRootIdentifier(node) {
  if (!node) return null;
  if (typeof node === 'string') return node;
  if (node.type === 'Identifier') return node.name || null;
  if (node.type === 'UnaryExpression' || node.type === 'UpdateExpression') {
    return extractRootIdentifier(node.argument);
  }
  if (node.type === 'CastExpression') {
    return extractRootIdentifier(node.expression);
  }
  if (node.type === 'MemberExpression' || node.type === 'ArrayAccessExpression') {
    return extractRootIdentifier(node.object);
  }
  return null;
}

function getCalleeName(callNode) {
  if (!callNode || !callNode.callee) return '';
  return callNode.callee.name || exprToString(callNode.callee);
}

function collectAstSignalText(ast) {
  if (!ast) return '';
  const tokens = [];
  if (Array.isArray(ast.directives)) {
    for (const d of ast.directives) {
      if (d && (d.raw || d.value)) tokens.push(d.raw || d.value);
    }
  }
  walkTree(ast, (node) => {
    if (node.type === 'FunctionDeclaration' && node.name) {
      tokens.push(node.name);
      for (const p of node.params || []) {
        if (p?.type) tokens.push(p.type);
        if (p?.name) tokens.push(p.name);
      }
    } else if (node.type === 'Identifier' && node.name) {
      tokens.push(node.name);
    } else if (node.type === 'VariableDeclaration' && node.dataType) {
      tokens.push(node.dataType);
    } else if (node.type === 'StructDeclaration' && (node.name || node.alias)) {
      if (node.name) tokens.push(node.name);
      if (node.alias) tokens.push(node.alias);
    }
  });
  return tokens.join(' ');
}

function collectIdentifiers(node) {
  const ids = new Set();
  if (!node) return ids;
  walkTree(node, (child) => {
    if (child.type === 'Identifier' && child.name) {
      ids.add(child.name);
    }
  });
  return ids;
}

function textContainsSensitiveIdent(nodeOrStr) {
  if (!nodeOrStr) return false;
  if (typeof nodeOrStr === 'string') {
    const words = nodeOrStr.match(/[A-Za-z_][A-Za-z0-9_]*/g) || [];
    return words.some((w) => SENSITIVE_DATA_PATTERN.test(w) && !NON_SECRET_KEY_EXCLUSION.test(w));
  }
  for (const id of collectIdentifiers(nodeOrStr)) {
    if (SENSITIVE_DATA_PATTERN.test(id) && !NON_SECRET_KEY_EXCLUSION.test(id)) {
      return true;
    }
  }
  return false;
}

function isLengthBoundsExpression(node) {
  if (!node) return false;
  const checkComparison = (expr) => {
    if (!expr) return false;
    const isRelOp =
      (expr.type === 'BinaryExpression' || expr.type === 'AssignmentExpression') &&
      ['<=', '<', '>=', '>', '==', '!='].includes(expr.operator);
    if (isRelOp) {
      const lhs = exprToString(expr.left);
      const rhs = exprToString(expr.right);
      const hasLenVar = /\b(len|length|frame_len|rx_len|payload_len|msg_len|size|bytes|cnt|count)\b/i.test(
        `${lhs} ${rhs}`
      );
      const hasBound = /\b(MAX_BUS_FRAME|MAX_FRAME|MAX_LEN|sizeof|max_|cap|buf_size|limit)\b|\d+/i.test(
        `${lhs} ${rhs}`
      );
      if (hasLenVar && hasBound) return true;
    }
    return false;
  };

  let matched = false;
  walkTree(node, (child) => {
    if (checkComparison(child)) {
      matched = true;
    } else if (child.type === 'CallExpression') {
      const callee = getCalleeName(child);
      if (/^(assert|static_assert|validate_frame_len|check_frame_bounds)$/i.test(callee)) {
        const argsStr = (child.args || child.arguments || []).map(exprToString).join(', ');
        if (/\b(len|length|frame_len|rx_len|size|MAX_BUS_FRAME|MAX_FRAME)\b/i.test(argsStr)) {
          matched = true;
        }
      }
    }
  });
  return matched;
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

export class BusCryptoAuditor {
  constructor(options = {}) {
    this.options = options;
  }

  /**
   * Detect Hardware Root-of-Trust bus protocol from AST and source text.
   * @param {object} ast
   * @param {string} sourceText
   * @returns {string|null}
   */
  detectBusProtocol(ast, sourceText = '') {
    const combined = `${sourceText || ''} ${collectAstSignalText(ast)}`.trim();
    if (!combined) return null;

    if (/\b(mctp|spdm)\b|mctp_i3c|spdm_recv|spdm_secured|spdm_encrypt|spdm_verify/i.test(combined)) {
      return BusProtocolType.MCTP_SPDM;
    }
    if (/\bespi\b|espi_oob|espi_vw|espi_flash/i.test(combined)) {
      return BusProtocolType.ESPI;
    }
    if (/\bi3c\b|i3c_device_do_priv_xfers|i3c_master_send_ccc|i3c_rx|i3c_recv_frame|i3c_cmd_dispatch|i3c_priv_xfer|I3C_ERR/i.test(combined)) {
      return BusProtocolType.I3C;
    }
    if (/\bspi\b|spi_sync|spi_write_then_read|spi_transfer|spi_send_frame|spi_rx|spi_recv_frame|tpm_tis_spi|spi_status|spi_cmd_handler|spi_message/i.test(combined)) {
      return BusProtocolType.SPI;
    }
    if (/\b(rot_recv_frame|rot_mailbox_recv|rot_dispatch_cmd|rot_unlock|rot_provision_key|rot_fw_update|ROT_TAMPER_STS)\b/i.test(combined)) {
      return BusProtocolType.GENERIC_BUS;
    }
    return null;
  }

  /**
   * Audit C/C++ AST for Hardware Root-of-Trust SPI/I3C/eSPI/MCTP/SPDM bus security defects (C-SEC-054).
   * @param {object} ast
   * @param {string} filePath
   * @param {object} context
   * @returns {{ findings: object[], summary: object }}
   */
  auditBusCryptoAst(ast, filePath = 'anonymous.c', context = {}) {
    const findings = [];
    const summary = {
      busCryptoAudited: true,
      detectedProtocol: null,
      totalBusViolations: 0,
      unencryptedTransferViolations: 0,
      missingHmacAuthViolations: 0,
      commandReplayViolations: 0,
      physicalTamperViolations: 0,
    };

    if (!ast) return { findings, summary };

    const sourceText = context.source || '';
    const rawLines = context.lines || (sourceText ? sourceText.split(/\r?\n/) : []);
    const lines = rawLines.map(stripComment);

    const detectedProtocol = this.detectBusProtocol(ast, sourceText);
    summary.detectedProtocol = detectedProtocol;

    if (!detectedProtocol) {
      return { findings, summary };
    }

    const functions = [];
    walkTree(ast, (node) => {
      if (node.type === 'FunctionDeclaration') {
        functions.push(node);
      }
    });

    // Track callers that enforce anti-replay before calling internal privileged helpers
    const replayProtectedCallees = this._collectReplayProtectedCallees(functions);

    for (let idx = 0; idx < functions.length; idx++) {
      const fn = functions[idx];
      const nextFnLine = idx + 1 < functions.length ? functions[idx + 1].line : null;
      const { start: fnStartLine, end: fnEndLine } = computeFunctionLineRange(fn, nextFnLine, lines.length);
      const fnSnippet = lines.slice(Math.max(0, fnStartLine - 1), fnEndLine).join('\n');

      if (!this._isBusFunctionContext(fn, fnSnippet)) {
        continue;
      }

      this._auditBusFunction(fn, fnSnippet, filePath, replayProtectedCallees, findings, summary);
    }

    summary.totalBusViolations = findings.length;
    return { findings, summary };
  }

  _collectReplayProtectedCallees(functions) {
    const protectedCallees = new Set();
    for (const fn of functions) {
      if (!fn.body) continue;
      if (this._fnHasAntiReplayCheck(fn, '')) {
        walkTree(fn.body, (node) => {
          if (node.type === 'CallExpression') {
            const callee = getCalleeName(node);
            if (BUS_PRIV_DISPATCH_FUNCS.has(callee)) {
              protectedCallees.add(callee);
            }
          }
        });
      }
    }
    return protectedCallees;
  }

  _isBusFunctionContext(fn, fnSnippet) {
    const fnName = fn.name || '';
    if (BUS_CONTEXT_FUNC_NAME_PATTERN.test(fnName)) {
      return true;
    }

    let hasBusCallOrSymbol = false;
    walkTree(fn, (node) => {
      if (node.type === 'CallExpression') {
        const callee = getCalleeName(node);
        if (
          BUS_TX_FUNCS.has(callee) ||
          BUS_RX_FUNCS.has(callee) ||
          BUS_PRIV_DISPATCH_FUNCS.has(callee) ||
          BUS_CONTEXT_FUNC_NAME_PATTERN.test(callee)
        ) {
          hasBusCallOrSymbol = true;
        }
      } else if (node.type === 'Identifier' && BUS_HARDWARE_IDENT_PATTERN.test(node.name || '')) {
        hasBusCallOrSymbol = true;
      }
    });

    if (!hasBusCallOrSymbol && BUS_HARDWARE_IDENT_PATTERN.test(fnSnippet)) {
      hasBusCallOrSymbol = true;
    }
    return hasBusCallOrSymbol;
  }

  _fnHasBusEncryption(fn, fnSnippet) {
    let encrypted = BUS_ENCRYPTION_PATTERN.test(fnSnippet);
    if (encrypted) return true;
    walkTree(fn, (node) => {
      if (node.type === 'CallExpression') {
        const callee = getCalleeName(node);
        if (BUS_ENCRYPTION_PATTERN.test(callee)) encrypted = true;
      } else if (node.type === 'Identifier' && BUS_ENCRYPTION_PATTERN.test(node.name || '')) {
        encrypted = true;
      }
    });
    return encrypted;
  }

  _fnHasFrameAuthVerify(fn, fnSnippet) {
    let verified = FRAME_AUTH_VERIFY_PATTERN.test(fnSnippet);
    if (verified) return true;
    walkTree(fn, (node) => {
      if (node.type === 'CallExpression') {
        const callee = getCalleeName(node);
        if (FRAME_AUTH_VERIFY_PATTERN.test(callee)) verified = true;
      }
    });
    return verified;
  }

  _fnHasFrameLengthBounds(fn) {
    let hasBounds = false;
    walkTree(fn, (node) => {
      if (node.type === 'IfStatement' && isLengthBoundsExpression(node.test)) {
        hasBounds = true;
      } else if (node.type === 'CallExpression') {
        const callee = getCalleeName(node);
        if (/^(assert|static_assert|validate_frame_len|check_frame_bounds)$/i.test(callee)) {
          if (isLengthBoundsExpression(node)) hasBounds = true;
        }
      }
    });
    return hasBounds;
  }

  _fnHasAntiReplayCheck(fn, fnSnippet) {
    let verified = false;
    walkTree(fn, (node) => {
      if (node.type === 'CallExpression') {
        const callee = getCalleeName(node);
        if (ANTI_REPLAY_CALL_PATTERN.test(callee)) {
          verified = true;
        }
        if (/^assert$/i.test(callee)) {
          const argStr = (node.args || node.arguments || []).map(exprToString).join(', ');
          if (ANTI_REPLAY_VAR_PATTERN.test(argStr)) verified = true;
        }
      } else if (node.type === 'IfStatement') {
        const testStr = exprToString(node.test);
        if (ANTI_REPLAY_VAR_PATTERN.test(testStr) && /<=|<|>=|>|!=|==/.test(testStr)) {
          verified = true;
        }
      } else if (node.type === 'BinaryExpression' || node.type === 'AssignmentExpression') {
        if (['<=', '<', '>=', '>', '!=', '=='].includes(node.operator)) {
          const exprStr = exprToString(node);
          if (ANTI_REPLAY_VAR_PATTERN.test(exprStr)) verified = true;
        }
      }
    });
    if (!verified && ANTI_REPLAY_CALL_PATTERN.test(fnSnippet)) {
      verified = true;
    }
    return verified;
  }

  _collectSensitiveBuffers(fn) {
    const sensitive = new Set();
    if (!fn) return sensitive;

    // Seed with function parameters that carry sensitive names
    for (const param of fn.params || []) {
      const pName = param?.name || '';
      if (pName && textContainsSensitiveIdent(pName)) {
        sensitive.add(pName);
      }
    }

    // Track variable declarations, assignments, memcpy, and spi_message_add_tail propagation (2 passes)
    for (let pass = 0; pass < 2; pass++) {
      walkTree(fn, (node) => {
        if (node.type === 'VariableDeclaration') {
          for (const decl of node.declarators || []) {
            if (!decl.name) continue;
            if (textContainsSensitiveIdent(decl.name) || textContainsSensitiveIdent(decl.init)) {
              sensitive.add(decl.name);
            }
          }
        } else if (node.type === 'AssignmentExpression' && node.operator === '=') {
          const lhsRoot = extractRootIdentifier(node.left);
          if (lhsRoot && (textContainsSensitiveIdent(node.right) || this._subtreeUsesAny(node.right, sensitive))) {
            sensitive.add(lhsRoot);
          }
        } else if (node.type === 'CallExpression') {
          const callee = getCalleeName(node);
          const args = node.args || node.arguments || [];
          if (/^(memcpy|memmove|strcpy|strncpy|snprintf|spi_message_add_tail)$/i.test(callee) && args.length >= 2) {
            if (callee === 'spi_message_add_tail') {
              const trVar = extractRootIdentifier(args[0]);
              const msgVar = extractRootIdentifier(args[1]);
              if (trVar && msgVar && sensitive.has(trVar)) {
                sensitive.add(msgVar);
              }
            } else {
              const dstVar = extractRootIdentifier(args[0]);
              const srcArg = args[1];
              if (dstVar && (textContainsSensitiveIdent(srcArg) || this._subtreeUsesAny(srcArg, sensitive))) {
                sensitive.add(dstVar);
              }
            }
          }
        }
      });
    }

    return sensitive;
  }

  _subtreeUsesAny(node, varSet) {
    if (!node || varSet.size === 0) return false;
    for (const id of collectIdentifiers(node)) {
      if (varSet.has(id)) return true;
    }
    return false;
  }

  _auditBusFunction(fn, fnSnippet, filePath, replayProtectedCallees, findings, summary) {
    const fnName = fn.name || 'anonymous_fn';
    const fnLine = fn.line || 1;
    const hasEncryption = this._fnHasBusEncryption(fn, fnSnippet);
    const sensitiveBuffers = this._collectSensitiveBuffers(fn);

    // 1. Audit Unencrypted Sensitive Bus Transfers (ROT_UNENCRYPTED_BUS_TRANSFER)
    const txCalls = [];
    const rxCalls = [];
    const privCalls = [];
    const physicalCalls = [];

    walkTree(fn, (node) => {
      if (node.type !== 'CallExpression') return;
      const callee = getCalleeName(node);
      if (BUS_TX_FUNCS.has(callee)) txCalls.push(node);
      if (BUS_RX_FUNCS.has(callee)) rxCalls.push(node);
      if (BUS_PRIV_DISPATCH_FUNCS.has(callee)) privCalls.push(node);
      if (PHYSICAL_TRANSFER_FUNCS.has(callee)) physicalCalls.push(node);
    });

    const reportedTxLines = new Set();
    for (const callNode of txCalls) {
      const callee = getCalleeName(callNode);
      const args = callNode.args || callNode.arguments || [];
      const line = callNode.line || fnLine;
      const carriesSensitiveArg = args.some(
        (arg) => textContainsSensitiveIdent(arg) || this._subtreeUsesAny(arg, sensitiveBuffers)
      );

      if (carriesSensitiveArg && !hasEncryption && !reportedTxLines.has(line)) {
        reportedTxLines.add(line);
        summary.unencryptedTransferViolations++;
        findings.push({
          ruleId: 'C-SEC-054',
          title: 'Hardware Root-of-Trust SPI/I3C Bus Unencrypted Transfer & Missing Frame Authentication',
          findingType: BusCryptoFindingType.ROT_UNENCRYPTED_BUS_TRANSFER,
          severity: 'CRITICAL',
          cwe: 'CWE-319',
          owasp: 'A02:2026 - Cryptographic Failures',
          cvss: {
            score: 9.0,
            severity: 'CRITICAL',
            vector: 'CVSS:3.1/AV:L/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:N',
          },
          file: filePath,
          line,
          function: fnName,
          message: `Unencrypted SPI/I3C bus transfer '${callee}()' in '${fnName}' transmits sensitive RoT payload (${args.map(exprToString).join(', ')}) over physical bus without TPM parameter encryption (TPMA_SESSION_ENCRYPT) or SPDM/AEAD encryption (spdm_secured_message / aes_gcm_encrypt).`,
          recommendation: `Wrap sensitive bus payloads with AES-GCM / SPDM secured session encryption or TPM 2.0 parameter encryption (TPMA_SESSION_ENCRYPT | TPMA_SESSION_DECRYPT) before invoking '${callee}'.`,
        });
      }
    }

    // 2. Audit Missing Bus Frame HMAC Authentication & Length Validation (ROT_MISSING_BUS_HMAC_AUTH)
    if (rxCalls.length > 0) {
      const consumesPayload = this._fnConsumesReceivedFrame(fn, rxCalls);
      const hasMacVerify = this._fnHasFrameAuthVerify(fn, fnSnippet);
      const hasLenBounds = this._fnHasFrameLengthBounds(fn);

      if (consumesPayload && (!hasMacVerify || !hasLenBounds)) {
        const firstRx = rxCalls[0];
        const rxCallee = getCalleeName(firstRx);
        const line = firstRx.line || fnLine;
        const missingParts = [];
        if (!hasMacVerify) missingParts.push('HMAC verification (hmac_verify / spdm_verify_mac / aead_decrypt)');
        if (!hasLenBounds) missingParts.push('frame length validation (len <= MAX_BUS_FRAME)');

        summary.missingHmacAuthViolations++;
        findings.push({
          ruleId: 'C-SEC-054',
          title: 'Missing Hardware Bus Frame Authentication & Length Bounds Validation',
          findingType: BusCryptoFindingType.ROT_MISSING_BUS_HMAC_AUTH,
          severity: 'HIGH',
          cwe: 'CWE-345',
          owasp: 'A02:2026 - Cryptographic Failures',
          cvss: {
            score: 8.4,
            severity: 'HIGH',
            vector: 'CVSS:3.1/AV:L/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H',
          },
          file: filePath,
          line,
          function: fnName,
          message: `Bus receive handler '${fnName}' receives frame via '${rxCallee}()' and parses/dispatches payload without ${missingParts.join(' and ')}. Unauthenticated or unbounded frames allow malformed bus payloads to trigger memory corruption or unauthorized RoT command execution.`,
          recommendation: `Perform strict frame length validation against MAX_BUS_FRAME and constant-time HMAC verification prior to copying or dispatching received bus frame fields.`,
        });
      }
    }

    // 3. Audit Bus Command Replay Protection (ROT_BUS_COMMAND_REPLAY)
    const hasAntiReplay = this._fnHasAntiReplayCheck(fn, fnSnippet);
    if (!hasAntiReplay) {
      const isDispatcherFn = BUS_PRIV_DISPATCH_FUNCS.has(fnName);
      if (privCalls.length > 0) {
        const firstPriv = privCalls[0];
        const privCallee = getCalleeName(firstPriv);
        summary.commandReplayViolations++;
        findings.push({
          ruleId: 'C-SEC-054',
          title: 'Hardware Root-of-Trust Bus Command Replay Vulnerability',
          findingType: BusCryptoFindingType.ROT_BUS_COMMAND_REPLAY,
          severity: 'HIGH',
          cwe: 'CWE-294',
          owasp: 'A02:2026 - Cryptographic Failures',
          cvss: {
            score: 8.1,
            severity: 'HIGH',
            vector: 'CVSS:3.1/AV:L/AC:L/PR:N/UI:N/S:U/C:N/I:H/A:H',
          },
          file: filePath,
          line: firstPriv.line || fnLine,
          function: fnName,
          message: `Privileged RoT bus command dispatch '${privCallee}()' in '${fnName}' executes without verifying a monotonic anti-replay counter (seq_num / monotone_counter / rollback_ctr) or fresh cryptographic nonce (nonce_verify).`,
          recommendation: `Enforce strict monotonic sequence verification (hdr->seq_num > ctx->last_seq_num) or fresh challenge nonce verification before dispatching privileged RoT operations.`,
        });
      } else if (isDispatcherFn && !replayProtectedCallees.has(fnName)) {
        summary.commandReplayViolations++;
        findings.push({
          ruleId: 'C-SEC-054',
          title: 'Hardware Root-of-Trust Bus Command Replay Vulnerability',
          findingType: BusCryptoFindingType.ROT_BUS_COMMAND_REPLAY,
          severity: 'HIGH',
          cwe: 'CWE-294',
          owasp: 'A02:2026 - Cryptographic Failures',
          cvss: {
            score: 8.1,
            severity: 'HIGH',
            vector: 'CVSS:3.1/AV:L/AC:L/PR:N/UI:N/S:U/C:N/I:H/A:H',
          },
          file: filePath,
          line: fnLine,
          function: fnName,
          message: `Privileged RoT bus command handler '${fnName}()' processes bus requests without verifying a monotonic anti-replay sequence counter or fresh cryptographic nonce.`,
          recommendation: `Validate monotonic seq_num against persistent rollback counter state or verify cryptographic nonce before executing '${fnName}'.`,
        });
      }
    }

    // 4. Audit Physical Tamper / Bus Error Status & Sensitive DMA Buffer Scrubbing (ROT_PHYSICAL_TAMPER_UNCHECKED)
    this._auditPhysicalTamperAndScrub(fn, fnSnippet, filePath, physicalCalls, findings, summary);
  }

  _fnConsumesReceivedFrame(fn, rxCalls) {
    const rxBuffers = new Set();
    for (const rxCall of rxCalls) {
      for (const arg of rxCall.args || rxCall.arguments || []) {
        const root = extractRootIdentifier(arg);
        if (root) rxBuffers.add(root);
      }
    }

    let consumes = false;
    walkTree(fn, (node) => {
      if (node.type === 'CallExpression') {
        const callee = getCalleeName(node);
        if (BUS_RX_FUNCS.has(callee)) return;
        if (
          /^(memcpy|memmove|strcpy|strncpy)$/i.test(callee) ||
          BUS_PRIV_DISPATCH_FUNCS.has(callee) ||
          /dispatch|handle_cmd|process_frame|exec_cmd|parse_frame|cmd_handler/i.test(callee)
        ) {
          consumes = true;
        }
      } else if (node.type === 'MemberExpression') {
        const objRoot = extractRootIdentifier(node.object);
        const propName = node.property?.name || '';
        if (
          (objRoot && rxBuffers.has(objRoot)) ||
          /^(cmd|opcode|payload|data)$/i.test(propName)
        ) {
          consumes = true;
        }
      } else if (node.type === 'ArrayAccessExpression') {
        const objRoot = extractRootIdentifier(node.object);
        if (objRoot && rxBuffers.has(objRoot)) {
          consumes = true;
        }
      }
    });
    return consumes;
  }

  _auditPhysicalTamperAndScrub(fn, fnSnippet, filePath, physicalCalls, findings, summary) {
    const fnName = fn.name || 'anonymous_fn';
    const fnLine = fn.line || 1;

    let usesPhysicalBusPrimitives = physicalCalls.length > 0;
    let hasTamperOrStatusIdent = TAMPER_OR_STATUS_IDENT_PATTERN.test(fnSnippet);
    let hasPhysicalHwControl = PHYSICAL_PRIMITIVE_IDENT_PATTERN.test(fnSnippet);

    walkTree(fn, (node) => {
      if (node.type === 'Identifier') {
        const name = node.name || '';
        if (TAMPER_OR_STATUS_IDENT_PATTERN.test(name)) hasTamperOrStatusIdent = true;
        if (PHYSICAL_PRIMITIVE_IDENT_PATTERN.test(name)) hasPhysicalHwControl = true;
      } else if (node.type === 'CallExpression') {
        const callee = getCalleeName(node);
        if (/^(cs_assert|cs_deassert|spi_cs_|fifo_write|fifo_read|dma_transfer|dma_submit)$/i.test(callee)) {
          hasPhysicalHwControl = true;
          usesPhysicalBusPrimitives = true;
        }
      }
    });

    if (!usesPhysicalBusPrimitives && !hasPhysicalHwControl) {
      return;
    }

    // Track return variables of physical transfer calls and check whether they are inspected
    const checkedVars = new Set();
    const callAssignedVars = [];
    const discardedCalls = [];

    const checkConditionForVars = (expr) => {
      for (const id of collectIdentifiers(expr)) {
        checkedVars.add(id);
      }
    };

    walkTree(fn, (node) => {
      if (node.type === 'IfStatement') {
        checkConditionForVars(node.test);
      } else if (node.type === 'CallExpression') {
        const callee = getCalleeName(node);
        if (/^assert$/i.test(callee)) {
          for (const arg of node.args || node.arguments || []) {
            checkConditionForVars(arg);
          }
        }
      } else if (node.type === 'ExpressionStatement' && node.expression?.type === 'CallExpression') {
        const callee = getCalleeName(node.expression);
        if (PHYSICAL_TRANSFER_FUNCS.has(callee)) {
          discardedCalls.push(node.expression);
        }
      } else if (node.type === 'VariableDeclaration') {
        for (const decl of node.declarators || []) {
          if (decl.init?.type === 'CallExpression' && PHYSICAL_TRANSFER_FUNCS.has(getCalleeName(decl.init))) {
            callAssignedVars.push({ varName: decl.name, callNode: decl.init });
          }
        }
      } else if (node.type === 'AssignmentExpression' && node.operator === '=') {
        if (node.right?.type === 'CallExpression' && PHYSICAL_TRANSFER_FUNCS.has(getCalleeName(node.right))) {
          const lhs = extractRootIdentifier(node.left);
          if (lhs) callAssignedVars.push({ varName: lhs, callNode: node.right });
        }
      }
    });

    const uncheckedAssigned = callAssignedVars.filter((item) => !checkedVars.has(item.varName));
    const hasUncheckedTransfer = discardedCalls.length > 0 || uncheckedAssigned.length > 0;

    if ((hasUncheckedTransfer || (hasPhysicalHwControl && physicalCalls.length === 0)) && !hasTamperOrStatusIdent) {
      const targetNode = discardedCalls[0] || uncheckedAssigned[0]?.callNode || fn;
      const targetName = targetNode === fn ? fnName : getCalleeName(targetNode);
      summary.physicalTamperViolations++;
      findings.push({
        ruleId: 'C-SEC-054',
        title: 'Physical Bus Tamper & Transfer Status Verification Omission',
        findingType: BusCryptoFindingType.ROT_PHYSICAL_TAMPER_UNCHECKED,
        severity: 'HIGH',
        cwe: 'CWE-354',
        owasp: 'A04:2026 - Insecure Design',
        cvss: {
          score: 7.6,
          severity: 'HIGH',
          vector: 'CVSS:3.1/AV:P/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H',
        },
        file: filePath,
        line: targetNode.line || fnLine,
        function: fnName,
        message: `Physical RoT bus transaction in '${fnName}' (${targetName}) fails to verify bus error / physical tamper status registers (ROT_TAMPER_STS, TPM_STS, I3C_ERR, spi_status) or transfer return code (< 0 / != 0). Physical fault or bus interposer tampering can silently corrupt transactions.`,
        recommendation: `Validate transfer return code (rc < 0 || rc != 0) and inspect ROT_TAMPER_STS / TPM_STS / I3C_ERR status registers on every physical bus transaction.`,
      });
    }

    // Check Condition B: Sensitive bus DMA / scratch buffers left unscrubbed at exit
    const localScratchDecls = [];
    let hasSensitiveContext = false;
    walkTree(fn, (node) => {
      if (node.type === 'VariableDeclaration') {
        for (const decl of node.declarators || []) {
          if (!decl.name) continue;
          if (textContainsSensitiveIdent(decl.name) || textContainsSensitiveIdent(decl.init)) {
            hasSensitiveContext = true;
          }
          if (DMA_SCRATCH_DECL_PATTERN.test(decl.name)) {
            localScratchDecls.push({ name: decl.name, line: node.line || fnLine });
          } else if (decl.isArray && /^(tx_buf|rx_buf|bus_buf|frame_buf|tmp_buf)$/i.test(decl.name)) {
            localScratchDecls.push({ name: decl.name, line: node.line || fnLine });
          }
        }
      } else if (node.type === 'Identifier' && textContainsSensitiveIdent(node.name)) {
        hasSensitiveContext = true;
      }
    });

    if (localScratchDecls.length > 0 && (hasSensitiveContext || /dma/i.test(localScratchDecls.map((d) => d.name).join(' ')))) {
      let hasScrub = BUFFER_SCRUB_PATTERN.test(fnSnippet);
      if (!hasScrub) {
        walkTree(fn, (node) => {
          if (node.type === 'CallExpression' && BUFFER_SCRUB_PATTERN.test(getCalleeName(node))) {
            hasScrub = true;
          }
        });
      }
      // Also recognize volatile byte-wise zeroization loop
      if (!hasScrub && /\bvolatile\b[\s\S]*?=\s*0\b/.test(fnSnippet)) {
        hasScrub = true;
      }

      if (!hasScrub) {
        const scratch = localScratchDecls[0];
        summary.physicalTamperViolations++;
        findings.push({
          ruleId: 'C-SEC-054',
          title: 'Unscrubbed Hardware Bus DMA/Scratch Buffer Remnants',
          findingType: BusCryptoFindingType.ROT_PHYSICAL_TAMPER_UNCHECKED,
          severity: 'HIGH',
          cwe: 'CWE-354',
          owasp: 'A04:2026 - Insecure Design',
          cvss: {
            score: 7.6,
            severity: 'HIGH',
            vector: 'CVSS:3.1/AV:P/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H',
          },
          file: filePath,
          line: scratch.line,
          function: fnName,
          message: `Physical bus DMA/scratch buffer '${scratch.name}' in '${fnName}' is not scrubbed with memset_s() or memzero_explicit() prior to function exit, risking cold-boot or physical DMA inspection recovery of sensitive RoT material.`,
          recommendation: `Zeroize '${scratch.name}' using memset_s() or memzero_explicit() along all exit paths before releasing bus DMA/scratch memory.`,
        });
      }
    }
  }
}
