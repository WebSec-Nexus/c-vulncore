// Enterprise Hardware PCIe IDE (Integrity and Data Encryption) Link Security Auditor
// Static Formal Analysis of PCI-SIG PCIe 6.0 IDE and CXL Link Security Invariants
// Rule: C-SEC-059 (PCIe IDE Link Session Key Desynchronization & Unencrypted Sideband Defect)
// CWE-320: Key Management Errors
// CWE-362: Concurrent Execution using Shared Resource with Improper Synchronization (Race Condition)
// CWE-319: Cleartext Transmission of Sensitive Information
// OWASP: A02:2026 - Cryptographic Failures & A04:2026 - Insecure Design
// Pure Node.js ESM - Zero third-party runtime dependencies

import { walk } from '../core/c_ast_parser.mjs';
import {
  CxlProtocolType,
  PcieIdeFindingType,
  CXL_HARDWARE_CONSTANTS,
} from './cxl_types.mjs';

const PCIE_IDE_CONTEXT_PATTERN =
  /\b(pcie_ide|ide_stream|ide_key|epoch_rollover|key_refresh|tlp_mac|sideband_msg|aes_gcm|pcie_tlp|ide_rekey)\b/i;

const IDE_KEY_REKEY_CALLS = new Set([
  'pcie_ide_key_refresh',
  'ide_rotate_keys',
  'ide_epoch_rollover',
  'pcie_ide_rekey',
  'ide_update_session_key',
  'pcie_ide_key_update',
  'cxl_ide_rekey',
  'ide_switch_key_epoch',
]);

const IDE_STREAM_PAUSE_CALLS = new Set([
  'pcie_ide_pause_stream',
  'ide_stream_pause',
  'pcie_ide_quiesce',
  'ide_pause_egress',
  'pcie_ide_stop_traffic',
]);

const IDE_STREAM_DRAIN_CALLS = new Set([
  'pcie_ide_drain_tlp',
  'wait_for_tlp_drain',
  'pcie_ide_drain_stream',
  'pcie_ide_wait_drain',
  'ide_drain_pipeline',
]);

const IDE_UNENCRYPTED_CALLS = new Set([
  'pcie_send_sideband',
  'pcie_raw_tlp_dispatch',
  'pcie_ide_send_unprotected',
  'cxl_send_sideband_msg',
  'pcie_send_unencrypted_config',
]);

const IDE_MAC_VERIFY_CALLS = new Set([
  'ide_verify_mac',
  'pcie_ide_check_mac',
  'ide_mac_validate',
  'ide_verify_tlp_mac',
  'cxl_ide_verify_mac',
]);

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

export class PcieIdeCryptoAuditor {
  constructor(options = {}) {
    this.options = options;
  }

  auditPcieIdeAst(ast, filePath = 'anonymous.c', context = {}) {
    const findings = [];
    const lines = context.lines || [];
    const source = context.source || '';

    // Fast-path context check
    if (!PCIE_IDE_CONTEXT_PATTERN.test(source) && !PCIE_IDE_CONTEXT_PATTERN.test(filePath)) {
      return {
        findings,
        summary: {
          totalViolations: 0,
          keyRenegotiationRaces: 0,
          unencryptedSidebandViolations: 0,
          streamIdDesyncs: 0,
          macVerificationBypasses: 0,
          ideAudited: false,
        },
      };
    }

    const functions = [];
    if (ast && ast.body) {
      walkTree(ast, (node) => {
        if (node.type === 'FunctionDeclaration') {
          functions.push(node);
        }
      });
    }

    let keyRenegotiationRaces = 0;
    let unencryptedSidebandViolations = 0;
    let streamIdDesyncs = 0;
    let macVerificationBypasses = 0;

    for (let i = 0; i < functions.length; i++) {
      const fn = functions[i];
      const nextFnLine = i + 1 < functions.length ? functions[i + 1].line : undefined;
      const { start: fnStartLine, end: fnEndLine } = computeFunctionLineRange(fn, nextFnLine, lines.length);
      const fnName = fn.name || 'anonymous';
      const fnCalls = [];
      const fnAssignments = [];
      const fnIfs = [];

      walkTree(fn, (node) => {
        if (node.type === 'CallExpression') {
          fnCalls.push(node);
        } else if (node.type === 'AssignmentExpression') {
          fnAssignments.push(node);
        } else if (node.type === 'IfStatement') {
          fnIfs.push(node);
        }
      });

      const callNames = fnCalls.map((c) => getCalleeName(c).toLowerCase());
      const hasPauseStream = callNames.some((c) => IDE_STREAM_PAUSE_CALLS.has(c));
      const hasDrainStream = callNames.some((c) => IDE_STREAM_DRAIN_CALLS.has(c));

      // 1. Check for KEY_RENEGOTIATION_RACE
      for (const call of fnCalls) {
        const callee = getCalleeName(call).toLowerCase();
        if (IDE_KEY_REKEY_CALLS.has(callee)) {
          if (!hasPauseStream || !hasDrainStream) {
            keyRenegotiationRaces++;
            findings.push({
              ruleId: 'C-SEC-059',
              title: 'PCIe IDE Key Epoch Rollover Race Without Stream Drainage',
              line: call.line || fn.line || 1,
              file: filePath,
              cwe: 'CWE-362',
              owasp: 'A02:2026 - Cryptographic Failures',
              cvss: {
                score: 8.7,
                severity: 'HIGH',
                vector: 'CVSS:3.1/AV:L/AC:H/PR:L/UI:N/S:C/C:H/I:H/A:N',
              },
              severity: 'HIGH',
              findingType: PcieIdeFindingType.KEY_RENEGOTIATION_RACE,
              message: `Function '${fnName}' re-keys PCIe IDE link session via '${callee}' without both pausing stream egress and draining in-flight TLPs. In-flight packets encrypted with previous epoch key will fail MAC verification or cause connection drop.`,
              remediation: `Call 'pcie_ide_pause_stream(stream);' and wait for 'pcie_ide_drain_stream(stream);' before committing key epoch rollover.`,
              sourceSnippet: lines[(call.line || fn.line || 1) - 1] || `${callee}(...);`,
            });
          }
        }
      }

      // 2. Check for UNENCRYPTED_SIDEBAND_TRANSACTION
      for (const call of fnCalls) {
        const callee = getCalleeName(call).toLowerCase();
        if (IDE_UNENCRYPTED_CALLS.has(callee)) {
          unencryptedSidebandViolations++;
          findings.push({
            ruleId: 'C-SEC-059',
            title: 'PCIe Sideband Packet Transmission Bypassing IDE Link Encryption',
            line: call.line || fn.line || 1,
            file: filePath,
            cwe: 'CWE-319',
            owasp: 'A02:2026 - Cryptographic Failures',
            cvss: {
              score: 9.3,
              severity: 'CRITICAL',
              vector: 'CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:N',
            },
            severity: 'CRITICAL',
            findingType: PcieIdeFindingType.UNENCRYPTED_SIDEBAND_TRANSACTION,
            message: `Function '${fnName}' dispatches unencrypted PCIe sideband/config transaction via '${callee}'. Sensitive telemetry or control words are exposed in cleartext across the physical PCIe bus.`,
            remediation: `Wrap all sideband transactions in IDE protected streams with authenticated encryption (AES-GCM-256).`,
            sourceSnippet: lines[(call.line || fn.line || 1) - 1] || `${callee}(...);`,
          });
        }
      }

      // 3. Check for IDE_STREAM_ID_DESYNC
      for (const assign of fnAssignments) {
        const leftStr = exprToString(assign.left).toLowerCase();
        if (
          leftStr.includes('stream_id') ||
          leftStr.includes('substream_id') ||
          leftStr.includes('ide_stream')
        ) {
          const fnSource = lines
            .slice(Math.max(0, fnStartLine - 1), fnEndLine)
            .join('\n');
          if (
            !fnSource.includes('max_streams') &&
            !fnSource.includes('MAX_STREAMS') &&
            !fnSource.includes('stream_cap') &&
            !fnSource.includes('validate_stream_id')
          ) {
            streamIdDesyncs++;
            findings.push({
              ruleId: 'C-SEC-059',
              title: 'PCIe IDE Stream ID Configuration Without Hardware Capability Validation',
              line: assign.line || fn.line || 1,
              file: filePath,
              cwe: 'CWE-320',
              owasp: 'A04:2026 - Insecure Design',
              cvss: {
                score: 7.8,
                severity: 'HIGH',
                vector: 'CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:N/I:H/A:H',
              },
              severity: 'HIGH',
              findingType: PcieIdeFindingType.IDE_STREAM_ID_DESYNC,
              message: `Stream ID assignment '${leftStr}' in '${fnName}' occurs without validating hardware stream count capability or peer stream ID mapping. Desynchronized stream IDs cause silent TLP drops.`,
              remediation: `Validate 'stream_id < pcie_ide_max_streams(dev)' prior to stream register programming.`,
              sourceSnippet: lines[(assign.line || fn.line || 1) - 1] || `${leftStr} = ...;`,
            });
          }
        }
      }

      // 4. Check for MAC_VERIFICATION_BYPASS
      for (const call of fnCalls) {
        const callee = getCalleeName(call).toLowerCase();
        if (IDE_MAC_VERIFY_CALLS.has(callee) || callee.includes('verify_mac')) {
          const fnSource = lines
            .slice(Math.max(0, fnStartLine - 1), fnEndLine)
            .join('\n');
          // Check if standard memcmp is used or if constant-time memcmp is missing
          if (fnSource.includes('memcmp(') && !fnSource.includes('CRYPTO_memcmp') && !fnSource.includes('cxl_const_memcmp')) {
            macVerificationBypasses++;
            findings.push({
              ruleId: 'C-SEC-059',
              title: 'PCIe IDE TLP MAC Verification Using Non-Constant-Time memcmp',
              line: call.line || fn.line || 1,
              file: filePath,
              cwe: 'CWE-320',
              owasp: 'A02:2026 - Cryptographic Failures',
              cvss: {
                score: 8.1,
                severity: 'HIGH',
                vector: 'CVSS:3.1/AV:L/AC:H/PR:L/UI:N/S:C/C:H/I:N/A:N',
              },
              severity: 'HIGH',
              findingType: PcieIdeFindingType.MAC_VERIFICATION_BYPASS,
              message: `Function '${fnName}' verifies PCIe IDE TLP MAC tag using variable-time 'memcmp'. Timing differences allow an adjacent attacker on the PCIe bus to forge authentication tags byte-by-byte.`,
              remediation: `Use 'CRYPTO_memcmp' or constant-time comparison helper 'cxl_ide_constant_time_memcmp' for all TLP authentication tags.`,
              sourceSnippet: lines[(call.line || fn.line || 1) - 1] || `${callee}(...);`,
            });
          }
        }
      }
    }

    // Regex fallback if no AST functions found
    if (functions.length === 0 && lines.length > 0) {
      for (let i = 0; i < lines.length; i++) {
        const line = lines[i];
        if (
          /\b(pcie_ide_key_refresh|ide_epoch_rollover)\b/.test(line) &&
          !source.includes('pcie_ide_pause_stream')
        ) {
          keyRenegotiationRaces++;
          findings.push({
            ruleId: 'C-SEC-059',
            title: 'PCIe IDE Key Epoch Rollover Race',
            line: i + 1,
            file: filePath,
            cwe: 'CWE-362',
            owasp: 'A02:2026 - Cryptographic Failures',
            cvss: {
              score: 8.7,
              severity: 'HIGH',
              vector: 'CVSS:3.1/AV:L/AC:H/PR:L/UI:N/S:C/C:H/I:H/A:N',
            },
            severity: 'HIGH',
            findingType: PcieIdeFindingType.KEY_RENEGOTIATION_RACE,
            message: `Key rollover without pausing egress stream.`,
            remediation: `Pause stream and drain TLPs.`,
            sourceSnippet: line.trim(),
          });
        }
      }
    }

    return {
      findings,
      summary: {
        totalViolations: findings.length,
        keyRenegotiationRaces,
        unencryptedSidebandViolations,
        streamIdDesyncs,
        macVerificationBypasses,
        ideAudited: true,
      },
    };
  }
}
