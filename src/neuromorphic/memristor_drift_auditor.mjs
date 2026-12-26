// Enterprise Synaptic Memristor Conductance State Drift Auditor
// Static Formal Analysis of Analog In-Memory Crossbar & STDP Invariants
// Rule: C-SEC-065 (Synaptic Memristor Conductance State Drift Invariant Violation)
// CWE-399: Resource Management Errors
// CWE-682: Incorrect Calculation
// CWE-1244: Internal Asset Exposed to Unprotected Read/Write in In-Memory Compute
// OWASP: A02:2026 - Cryptographic & Hardware Invariants
// Pure Node.js ESM - Zero third-party runtime dependencies

import { walk } from '../core/c_ast_parser.mjs';
import {
  MemristorFindingType,
  NEUROMORPHIC_CONSTANTS,
} from './neuromorphic_types.mjs';

const MEMRISTOR_CONTEXT_PATTERN =
  /\b(memristor|crossbar|conductance|reram|pcm|fefet|synaptic_drift|hrs_lrs|stdp|weight_update|analog_synapse|programming_pulse)\b/i;

const DRIFT_COMPENSATION_PATTERNS = [
  /\bmemristor_calibrate_drift\b/i,
  /\bcrossbar_drift_compensate\b/i,
  /\brefresh_conductance_drift\b/i,
  /\bapply_drift_compensation\b/i,
  /\bcompensate_drift\b/i,
  /\bdrift_correction\b/i,
  /\btime_elapsed\s*\*\s*drift_coeff/i,
  /\bpowf?\s*\(\s*(?:t|time)/i,
];

const RATIO_CHECK_PATTERNS = [
  /\bcheck_hrs_lrs_ratio\b/i,
  /\bis_state_collapsed\b/i,
  /\br_hrs\s*\/\s*r_lrs\s*>=\s*(?:10|MIN_HRS_LRS_RATIO)/i,
  /\br_hrs\s*<\s*r_lrs\s*\*\s*(?:10|MIN_HRS_LRS_RATIO)/i,
  /\bratio\s*>=\s*(?:10|MIN_HRS_LRS_RATIO)/i,
  /\bratio\s*<\s*(?:10|MIN_HRS_LRS_RATIO)/i,
  /\bvalidate_on_off_ratio\b/i,
];

const WRITE_VERIFY_PATTERNS = [
  /program_and_verify/i,
  /verify_conductance/i,
  /read_feedback/i,
  /verify_pulse/i,
  /fabsf?\s*\([^)]*-\s*target[^)]*\)\s*<=/i,
  /closed_loop/i,
  /retry\s*</i,
];

const STDP_CLIPPING_PATTERNS = [
  /\bclamp\b/i,
  /\bfminf?\b/i,
  /\bfmaxf?\b/i,
  /\bclip_weight\b/i,
  /\bweight\s*>\s*(?:W_MAX|WEIGHT_MAX|MAX_WEIGHT)/i,
  /\bw\s*>\s*(?:W_MAX|WEIGHT_MAX|MAX_WEIGHT)/i,
  /\bweight\s*<\s*(?:W_MIN|WEIGHT_MIN|MIN_WEIGHT)/i,
  /\bw\s*<\s*(?:W_MIN|WEIGHT_MIN|MIN_WEIGHT)/i,
];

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

export class MemristorDriftAuditor {
  constructor(options = {}) {
    this.options = options;
  }

  /**
   * Audit C/C++ AST and raw code for synaptic memristor drift defects (C-SEC-065).
   * @param {object} ast
   * @param {string} filePath
   * @param {object} context
   * @returns {{ findings: object[], summary: object }}
   */
  auditMemristorDriftAst(ast, filePath = 'anonymous.c', context = {}) {
    const findings = [];
    const source = context.source || context.preprocessedSource || context.sourceCode || (ast && ast.rawSource) || '';
    const lines = context.lines || (source ? source.split(/\r?\n/) : []);

    const isMemristorRelevant =
      MEMRISTOR_CONTEXT_PATTERN.test(filePath) || MEMRISTOR_CONTEXT_PATTERN.test(source);

    if (!isMemristorRelevant) {
      return {
        findings: [],
        summary: {
          totalViolations: 0,
          driftUnchecked: 0,
          ratioCollapses: 0,
          writeVerifyOmissions: 0,
          stdpUnbounded: 0,
          memristorAudited: false,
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

    let driftUnchecked = 0;
    let ratioCollapses = 0;
    let writeVerifyOmissions = 0;
    let stdpUnbounded = 0;

    for (let i = 0; i < functions.length; i++) {
      const fn = functions[i];
      const nextFnLine = i + 1 < functions.length ? functions[i + 1].line : undefined;
      const { start: fnStartLine, end: fnEndLine } = computeFunctionLineRange(fn, nextFnLine, lines.length);
      const fnName = fn.name || (fn.id && fn.id.name) || 'anonymous';
      const fnText = stripComments(lines.slice(Math.max(0, fnStartLine - 1), fnEndLine).join('\n'));

      const fnFindings = this._auditFunctionScope(fn, fnName, filePath, fnText, fnStartLine);
      for (const f of fnFindings) {
        findings.push(f);
        if (f.findingType === MemristorFindingType.MEMRISTOR_CONDUCTANCE_DRIFT_UNCHECKED) {
          driftUnchecked++;
        } else if (f.findingType === MemristorFindingType.RESISTANCE_STATE_ON_OFF_RATIO_COLLAPSE) {
          ratioCollapses++;
        } else if (f.findingType === MemristorFindingType.WRITE_VERIFY_PULSE_OMISSION) {
          writeVerifyOmissions++;
        } else if (f.findingType === MemristorFindingType.STDP_WEIGHT_UPDATE_UNBOUNDED) {
          stdpUnbounded++;
        }
      }
    }

    return {
      findings,
      summary: {
        totalViolations: findings.length,
        driftUnchecked,
        ratioCollapses,
        writeVerifyOmissions,
        stdpUnbounded,
        memristorAudited: true,
      },
    };
  }

  _auditFunctionScope(fnNode, fnName, filePath, fnText, fnStartLine) {
    const findings = [];
    const hasDriftCompensation = DRIFT_COMPENSATION_PATTERNS.some((pat) => pat.test(fnText));
    const hasRatioCheck = RATIO_CHECK_PATTERNS.some((pat) => pat.test(fnText));
    const hasWriteVerify = WRITE_VERIFY_PATTERNS.some((pat) => pat.test(fnText));
    const hasStdpClipping = STDP_CLIPPING_PATTERNS.some((pat) => pat.test(fnText));

    let readsConductance = false;
    let evaluatesRatio = false;
    let programsPulse = false;
    let updatesStdp = false;

    let readNode = null;
    let ratioNode = null;
    let pulseNode = null;
    let stdpNode = null;

    walkTree(fnNode, (node) => {
      // 1. Conductance read calls or field accesses
      if (node.type === 'CallExpression') {
        const callee = (node.callee ? (node.callee.name || exprToString(node.callee)) : '').toLowerCase();
        if (
          callee.includes('read_conductance') ||
          callee.includes('read_weight') ||
          callee.includes('crossbar_read') ||
          callee.includes('reram_read') ||
          callee.includes('memristor_read')
        ) {
          readsConductance = true;
          if (!readNode) readNode = node;
        }
        if (
          callee.includes('programming_pulse') ||
          callee.includes('write_pulse') ||
          callee.includes('apply_pulse') ||
          callee.includes('reram_pulse') ||
          callee.includes('pulse_cell') ||
          callee.includes('set_conductance')
        ) {
          programsPulse = true;
          if (!pulseNode) pulseNode = node;
        }
        if (
          callee.includes('stdp') ||
          callee.includes('plasticity') ||
          callee.includes('update_synapse')
        ) {
          updatesStdp = true;
          if (!stdpNode) stdpNode = node;
        }
      }

      if (node.type === 'MemberExpression') {
        const propStr = exprToString(node.property).toLowerCase();
        if (propStr === 'conductance' || propStr === 'g_synapse' || propStr === 'g_conductance') {
          readsConductance = true;
          if (!readNode) readNode = node;
        }
        if (propStr === 'r_hrs' || propStr === 'r_lrs' || propStr === 'hrs' || propStr === 'lrs') {
          evaluatesRatio = true;
          if (!ratioNode) ratioNode = node;
        }
      }

      if (node.type === 'BinaryExpression') {
        const leftStr = exprToString(node.left).toLowerCase();
        const rightStr = exprToString(node.right).toLowerCase();
        if (
          (leftStr.includes('hrs') && rightStr.includes('lrs')) ||
          (leftStr.includes('r_hrs') && rightStr.includes('r_lrs')) ||
          (node.operator === '/' && (leftStr.includes('hrs') || rightStr.includes('lrs')))
        ) {
          evaluatesRatio = true;
          if (!ratioNode) ratioNode = node;
        }
      }
    });

    // Check 1: MEMRISTOR_CONDUCTANCE_DRIFT_UNCHECKED
    if (readsConductance && !hasDriftCompensation && !hasWriteVerify) {
      const line = readNode ? (readNode.line || fnStartLine) : fnStartLine;
      findings.push({
        ruleId: 'C-SEC-065',
        findingType: MemristorFindingType.MEMRISTOR_CONDUCTANCE_DRIFT_UNCHECKED,
        severity: 'HIGH',
        cwe: 'CWE-399',
        message: `Memristive crossbar weight read in '${fnName}' omits temporal conductance drift compensation`,
        file: filePath,
        line,
        recommendation:
          'Incorporate periodic drift calibration (memristor_calibrate_drift) using empirical power-law decay models G(t) = G0 * (t/t0)^(-nu).',
      });
    }

    // Check 2: RESISTANCE_STATE_ON_OFF_RATIO_COLLAPSE
    if (evaluatesRatio && !hasRatioCheck) {
      const line = ratioNode ? (ratioNode.line || fnStartLine) : fnStartLine;
      findings.push({
        ruleId: 'C-SEC-065',
        findingType: MemristorFindingType.RESISTANCE_STATE_ON_OFF_RATIO_COLLAPSE,
        severity: 'HIGH',
        cwe: 'CWE-682',
        message: `Memristor resistance state evaluation in '${fnName}' lacks minimum HRS/LRS ratio assertion (>= 10.0)`,
        file: filePath,
        line,
        recommendation:
          'Assert minimum acceptable HRS/LRS ratio threshold (R_HRS / R_LRS >= 10.0) to detect analog state retention collapse.',
      });
    }

    // Check 3: WRITE_VERIFY_PULSE_OMISSION
    if (programsPulse && !hasWriteVerify) {
      const line = pulseNode ? (pulseNode.line || fnStartLine) : fnStartLine;
      findings.push({
        ruleId: 'C-SEC-065',
        findingType: MemristorFindingType.WRITE_VERIFY_PULSE_OMISSION,
        severity: 'HIGH',
        cwe: 'CWE-1244',
        message: `Analog crossbar programming pulse in '${fnName}' operates open-loop without write-and-verify feedback loop`,
        file: filePath,
        line,
        recommendation:
          'Enforce closed-loop write-and-verify programming (program_and_verify) to ensure conductance reaches target tolerance window.',
      });
    }

    // Check 4: STDP_WEIGHT_UPDATE_UNBOUNDED
    if (updatesStdp && !hasStdpClipping) {
      const line = stdpNode ? (stdpNode.line || fnStartLine) : fnStartLine;
      findings.push({
        ruleId: 'C-SEC-065',
        findingType: MemristorFindingType.STDP_WEIGHT_UPDATE_UNBOUNDED,
        severity: 'HIGH',
        cwe: 'CWE-190',
        message: `Spike-Timing-Dependent Plasticity (STDP) weight update in '${fnName}' lacks saturation bounds clipping`,
        file: filePath,
        line,
        recommendation:
          'Apply strict weight clipping [W_MIN, W_MAX] on STDP delta accumulation to prevent runaway gradient explosion.',
      });
    }

    return findings;
  }
}
