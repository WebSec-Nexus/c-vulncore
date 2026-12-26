// Enterprise Multi-Die DICE/SPDM Attestation & Debug Port Unlock Auditor
// Static Formal Analysis of Universal Chiplet Interconnect Express (UCIe 1.0 / 1.1 / 2.0) Invariants
// Rule: C-SEC-063 (Multi-Die DICE Attestation Chain & Debug Unlock Bypass)
// CWE-287: Improper Authentication
// CWE-1274: Improper Access Control for Hardware Debug Interface
// CWE-1279: Cryptographic Operations are not Resistant to Physical/Side-Channel Attacks
// OWASP: A07:2026 - Identification and Authentication Failures & A01:2026 - Broken Access Control
// Pure Node.js ESM - Zero third-party runtime dependencies

import { walk } from '../core/c_ast_parser.mjs';
import {
  DieAttestationFindingType,
  UCIE_HARDWARE_CONSTANTS,
} from './ucie_types.mjs';

const DIE_CONTEXT_PATTERN =
  /\b(die|chiplet|spdm|dice|attestation|aperture|jtag|dci|d2d_aperture|fuse|debug_port|base_die|compute_die)\b/i;

const DIE_INIT_CALLS = new Set([
  'ucie_init_die',
  'chiplet_link_up',
  'd2d_establish_channel',
  'init_compute_die',
  'ucie_activate_die',
  'd2d_link_activate',
  'chiplet_enable_channel',
]);

const ATTESTATION_VERIFY_CALLS = new Set([
  'spdm_get_measurements',
  'dice_verify_chain',
  'ucie_attest_peer_die',
  'spdm_challenge',
  'verify_die_certificate',
  'spdm_verify_measurement_summary',
  'dice_evaluate_cert_chain',
  'ucie_verify_die_identity',
]);

const DMA_APERTURE_CALLS = new Set([
  'ucie_dma_map',
  'chiplet_dma_route',
  'd2d_aperture_config',
  'set_chiplet_window',
  'ucie_setup_aperture',
  'd2d_configure_dma_aperture',
  'chiplet_map_shared_memory',
]);

const DIE_MASK_CALLS = new Set([
  'd2d_aperture_set_allowed_die_mask',
  'set_allowed_dies',
  'ucie_set_die_permission_mask',
  'configure_allowed_die_id',
  'd2d_set_die_mask',
  'aperture_filter_die_id',
]);

const DEBUG_UNLOCK_CALLS = new Set([
  'ucie_debug_unlock',
  'jtag_enable_d2d',
  'dci_unlock_chiplet',
  'd2d_tap_enable',
  'enable_jtag',
  'ucie_enable_debug_port',
  'chiplet_jtag_unlock',
  'dci_enable_probe',
]);

const FUSE_CHECK_CALLS = new Set([
  'is_fuse_blown',
  'is_security_locked',
  'debug_auth_verify',
  'check_production_fuse',
  'verify_jtag_auth_token',
  'is_production_mode',
  'security_fuse_is_burned',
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

export class DieAttestationAuditor {
  constructor(options = {}) {
    this.options = options;
  }

  /**
   * Audit C/C++ AST and raw code for multi-die attestation & debug unlock defects (C-SEC-063).
   * @param {object} ast
   * @param {string} filePath
   * @param {object} context
   * @returns {{ findings: object[], summary: object }}
   */
  auditDieAttestationAst(ast, filePath = 'anonymous.c', context = {}) {
    const findings = [];
    const source = context.source || context.preprocessedSource || context.sourceCode || (ast && ast.rawSource) || '';
    const lines = context.lines || (source ? source.split(/\r?\n/) : []);

    let isRelevant = DIE_CONTEXT_PATTERN.test(filePath) || DIE_CONTEXT_PATTERN.test(source);

    if (!isRelevant && ast) {
      walkTree(ast, (node) => {
        if (node.type === 'CallExpression') {
          const callee = getCalleeName(node).toLowerCase();
          if (
            DIE_INIT_CALLS.has(callee) ||
            DMA_APERTURE_CALLS.has(callee) ||
            DEBUG_UNLOCK_CALLS.has(callee) ||
            callee.includes('chiplet') ||
            callee.includes('spdm') ||
            callee.includes('dice')
          ) {
            isRelevant = true;
          }
        }
      });
    }

    if (!isRelevant) {
      return {
        findings: [],
        summary: {
          totalViolations: 0,
          attestationBypasses: 0,
          apertureOmissions: 0,
          debugUnlockExposures: 0,
          dieAttestationAudited: false,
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

    let attestationBypasses = 0;
    let apertureOmissions = 0;
    let debugUnlockExposures = 0;

    for (let i = 0; i < functions.length; i++) {
      const fn = functions[i];
      const nextFnLine = i + 1 < functions.length ? functions[i + 1].line : undefined;
      const { start: fnStartLine, end: fnEndLine } = computeFunctionLineRange(fn, nextFnLine, lines.length);
      const fnName = fn.name || (fn.id && fn.id.name) || 'anonymous';
      const fnText = stripComments(lines.slice(Math.max(0, fnStartLine - 1), fnEndLine).join('\n'));

      const fnFindings = this._auditFunctionScope(fn, fnName, filePath, fnText, fnStartLine);
      for (const f of fnFindings) {
        findings.push(f);
        if (f.findingType === DieAttestationFindingType.SPDM_ATTESTATION_CHAIN_BYPASS) {
          attestationBypasses++;
        } else if (f.findingType === DieAttestationFindingType.DMA_APERTURE_ISOLATION_OMISSION) {
          apertureOmissions++;
        } else if (f.findingType === DieAttestationFindingType.DEBUG_PORT_UNLOCK_EXPOSURE) {
          debugUnlockExposures++;
        }
      }
    }

    return {
      findings,
      summary: {
        totalViolations: findings.length,
        attestationBypasses,
        apertureOmissions,
        debugUnlockExposures,
        dieAttestationAudited: true,
      },
    };
  }

  _auditFunctionScope(fnNode, fnName, filePath, fnText, fnStartLine) {
    const findings = [];
    let hasAttestationVerify = false;
    let hasDieMaskConfig = false;
    let hasFuseCheck = false;

    const initCalls = [];
    const dmaCalls = [];
    const debugCalls = [];

    walkTree(fnNode, (node) => {
      if (node.type === 'CallExpression') {
        const callee = getCalleeName(node).toLowerCase();
        if (ATTESTATION_VERIFY_CALLS.has(callee)) {
          hasAttestationVerify = true;
        }
        if (DIE_MASK_CALLS.has(callee)) {
          hasDieMaskConfig = true;
        }
        if (FUSE_CHECK_CALLS.has(callee)) {
          hasFuseCheck = true;
        }
        if (DIE_INIT_CALLS.has(callee)) {
          initCalls.push({ node, callee });
        }
        if (DMA_APERTURE_CALLS.has(callee)) {
          dmaCalls.push({ node, callee });
        }
        if (DEBUG_UNLOCK_CALLS.has(callee)) {
          debugCalls.push({ node, callee });
        }
      }

      if (node.type === 'BinaryExpression') {
        const expr = `${exprToString(node.left)} ${node.operator} ${exprToString(node.right)}`;
        if (/allowed_die_mask|die_mask|allowed_dies|aperture_limit/i.test(expr)) {
          hasDieMaskConfig = true;
        }
        if (/fuse_blown|sec_locked|is_production|fuse_state/i.test(expr)) {
          hasFuseCheck = true;
        }
      }
    });

    if (/spdm_get_measurements|dice_verify_chain|ucie_attest_peer_die|verify_die_certificate/i.test(fnText)) {
      hasAttestationVerify = true;
    }
    if (/d2d_aperture_set_allowed_die_mask|allowed_die_mask|set_allowed_dies/i.test(fnText)) {
      hasDieMaskConfig = true;
    }
    if (/is_fuse_blown|debug_auth_verify|is_security_locked|SECURE_BOOT_FUSE/i.test(fnText)) {
      hasFuseCheck = true;
    }

    // 1. Audit Die Link Init for SPDM/DICE Attestation
    for (const init of initCalls) {
      if (!hasAttestationVerify) {
        findings.push({
          ruleId: 'C-SEC-063',
          title: 'Multi-Die DICE/SPDM Attestation Chain Verification Bypass',
          message: `Function '${fnName}' activates multi-die chiplet interconnect via '${init.callee}' without validating peer die identity via SPDM measurements or DICE certificate chain.`,
          severity: 'CRITICAL',
          findingType: DieAttestationFindingType.SPDM_ATTESTATION_CHAIN_BYPASS,
          line: init.node.line || fnStartLine || 1,
          column: init.node.column || 1,
          file: filePath,
          cwe: 'CWE-287',
          owasp: 'A07:2026 - Identification and Authentication Failures',
          cvss: {
            score: 9.0,
            severity: 'CRITICAL',
            vector: 'CVSS:3.1/AV:L/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H',
          },
          function: fnName,
          symbol: init.callee,
        });
      }
    }

    // 2. Audit Cross-Chiplet DMA Aperture Isolation
    for (const dma of dmaCalls) {
      if (!hasDieMaskConfig) {
        findings.push({
          ruleId: 'C-SEC-063',
          title: 'Cross-Chiplet DMA Aperture Isolation & Die-ID Mask Omission',
          message: `Function '${fnName}' configures cross-chiplet memory aperture via '${dma.callee}' without enforcing Die-ID filtering mask or strict aperture window boundary limits (CWE-1279, CWE-1274).`,
          severity: 'CRITICAL',
          findingType: DieAttestationFindingType.DMA_APERTURE_ISOLATION_OMISSION,
          line: dma.node.line || fnStartLine || 1,
          column: dma.node.column || 1,
          file: filePath,
          cwe: 'CWE-1279',
          owasp: 'A01:2026 - Broken Access Control',
          cvss: {
            score: 8.8,
            severity: 'HIGH',
            vector: 'CVSS:3.1/AV:L/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:N',
          },
          function: fnName,
          symbol: dma.callee,
        });
      }
    }

    // 3. Audit Hardware Debug Port (JTAG/DCI) Unlock
    for (const dbg of debugCalls) {
      if (!hasFuseCheck) {
        findings.push({
          ruleId: 'C-SEC-063',
          title: 'Unvalidated Chiplet Hardware Debug Port (JTAG/DCI) Unlock Exposure',
          message: `Function '${fnName}' unlocks or enables chiplet hardware debug interface via '${dbg.callee}' without verifying hardware security fuse state or production lock (CWE-1274).`,
          severity: 'CRITICAL',
          findingType: DieAttestationFindingType.DEBUG_PORT_UNLOCK_EXPOSURE,
          line: dbg.node.line || fnStartLine || 1,
          column: dbg.node.column || 1,
          file: filePath,
          cwe: 'CWE-1274',
          owasp: 'A01:2026 - Broken Access Control',
          cvss: {
            score: 9.1,
            severity: 'CRITICAL',
            vector: 'CVSS:3.1/AV:L/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H',
          },
          function: fnName,
          symbol: dbg.callee,
        });
      }
    }

    return findings;
  }
}
