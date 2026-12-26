// Enterprise Neuromorphic Spike Potential & LIF Integration Auditor
// Static Formal Analysis of Spiking Neural Network (SNN) Invariants
// Rule: C-SEC-064 (Neuromorphic Spike Integration Potential Overflow Defect)
// CWE-190: Integer Overflow or Wraparound
// CWE-682: Incorrect Calculation
// CWE-754: Improper Check for Unusual Conditions
// OWASP: A03:2026 - Injection & Arithmetic Integrity Failures
// Pure Node.js ESM - Zero third-party runtime dependencies

import { walk } from '../core/c_ast_parser.mjs';
import {
  SpikeFindingType,
  NEUROMORPHIC_CONSTANTS,
} from './neuromorphic_types.mjs';

const NEUROMORPHIC_CONTEXT_PATTERN =
  /\b(neuromorphic|snn|lif|alif|spike|spiking|synapse|synaptic|membrane|membrane_potential|v_mem|v_thresh|refractory|leaky_integrate|izhikevich)\b/i;

const POTENTIAL_VARS = new Set([
  'v_mem',
  'v_potential',
  'membrane_potential',
  'potential',
  'v',
  'neuron_v',
  'state_v',
  'v_m',
]);

const SATURATION_PATTERNS = [
  /__builtin_add_overflow/i,
  /\bclamp\b/i,
  /\bsaturat/i,
  /\bmin\s*\(/i,
  /\bmax\s*\(/i,
  /\bfmin\b/i,
  /\bfmax\b/i,
  /\bclip\b/i,
  /\bbounds_check\b/i,
  /\bv_mem\s*>\s*(?:V_MAX|INT16_MAX|INT32_MAX|MAX_POTENTIAL|THRESHOLD)/i,
  /\bpotential\s*>\s*(?:V_MAX|INT16_MAX|INT32_MAX|MAX_POTENTIAL|THRESHOLD)/i,
];

const REFRACTORY_PATTERNS = [
  /\brefractory(?:_ticks|_count|_timer|_period|_cycles)?\b/i,
  /\bt_ref\b/i,
  /\bin_refractory\b/i,
  /\bis_refractory\b/i,
  /\bcheck_refractory\b/i,
];

const RESET_PATTERNS = [
  /(?:->|\.)?(?:v_mem|potential|v)\s*=\s*(?:[A-Z0-9_]*RESET|RESTING|0\b)/i,
  /(?:->|\.)?(?:v_mem|potential|v)\s*-=\s*(?:[A-Z0-9_]*(?:THRESH|THRESHOLD))/i,
  /\breset_potential\b/i,
  /\bneuron_reset\b/i,
  /\bv_reset\b/i,
  /\breset\b/i,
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

export class SpikePotentialAuditor {
  constructor(options = {}) {
    this.options = options;
  }

  /**
   * Audit C/C++ AST and raw code for neuromorphic spike potential defects (C-SEC-064).
   * @param {object} ast
   * @param {string} filePath
   * @param {object} context
   * @returns {{ findings: object[], summary: object }}
   */
  auditSpikePotentialAst(ast, filePath = 'anonymous.c', context = {}) {
    const findings = [];
    const source = context.source || context.preprocessedSource || context.sourceCode || (ast && ast.rawSource) || '';
    const lines = context.lines || (source ? source.split(/\r?\n/) : []);

    const isNeuromorphicRelevant =
      NEUROMORPHIC_CONTEXT_PATTERN.test(filePath) || NEUROMORPHIC_CONTEXT_PATTERN.test(source);

    if (!isNeuromorphicRelevant) {
      return {
        findings: [],
        summary: {
          totalViolations: 0,
          potentialOverflows: 0,
          refractoryBypasses: 0,
          resetOmissions: 0,
          quantizationOverflows: 0,
          spikeAudited: false,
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

    let potentialOverflows = 0;
    let refractoryBypasses = 0;
    let resetOmissions = 0;
    let quantizationOverflows = 0;

    for (let i = 0; i < functions.length; i++) {
      const fn = functions[i];
      const nextFnLine = i + 1 < functions.length ? functions[i + 1].line : undefined;
      const { start: fnStartLine, end: fnEndLine } = computeFunctionLineRange(fn, nextFnLine, lines.length);
      const fnName = fn.name || (fn.id && fn.id.name) || 'anonymous';
      const fnText = stripComments(lines.slice(Math.max(0, fnStartLine - 1), fnEndLine).join('\n'));

      const fnFindings = this._auditFunctionScope(fn, fnName, filePath, fnText, fnStartLine);
      for (const f of fnFindings) {
        findings.push(f);
        if (f.findingType === SpikeFindingType.SPIKE_POTENTIAL_INTEGER_OVERFLOW) {
          potentialOverflows++;
        } else if (f.findingType === SpikeFindingType.REFRACTORY_PERIOD_BYPASS) {
          refractoryBypasses++;
        } else if (f.findingType === SpikeFindingType.MEMBRANE_RESET_OMISSION) {
          resetOmissions++;
        } else if (f.findingType === SpikeFindingType.SYNAPTIC_WEIGHT_QUANTIZATION_OVERFLOW) {
          quantizationOverflows++;
        }
      }
    }

    return {
      findings,
      summary: {
        totalViolations: findings.length,
        potentialOverflows,
        refractoryBypasses,
        resetOmissions,
        quantizationOverflows,
        spikeAudited: true,
      },
    };
  }

  _auditFunctionScope(fnNode, fnName, filePath, fnText, fnStartLine) {
    const findings = [];
    let hasSaturatingGuard = SATURATION_PATTERNS.some((pat) => pat.test(fnText));
    let hasRefractoryCheck = REFRACTORY_PATTERNS.some((pat) => pat.test(fnText));
    let hasResetLogic = RESET_PATTERNS.some((pat) => pat.test(fnText));

    let performsIntegration = false;
    let performsFiring = false;
    let integrationNode = null;
    let firingNode = null;
    const quantizationCasts = [];

    walkTree(fnNode, (node) => {
      // 1. Detect integration assignments (v_mem += ... or v_mem = v_mem + ...)
      if (node.type === 'AssignmentExpression') {
        const leftStr = exprToString(node.left).toLowerCase();
        const isPotentialVar =
          Array.from(POTENTIAL_VARS).some((v) => leftStr === v || leftStr.endsWith(`.${v}`) || leftStr.endsWith(`->${v}`));

        if (isPotentialVar) {
          const rightStr = exprToString(node.right).toLowerCase();
          if (
            rightStr === '0' ||
            rightStr.includes('reset') ||
            rightStr.includes('resting') ||
            (node.operator === '-=' && (rightStr.includes('thresh') || rightStr.includes('threshold')))
          ) {
            hasResetLogic = true;
          }

          if (node.operator === '+=' || node.operator === '=') {
            if (
              node.operator === '+=' ||
              rightStr.includes('+') ||
              rightStr.includes('weight') ||
              rightStr.includes('input') ||
              rightStr.includes('spike') ||
              rightStr.includes('current')
            ) {
              if (rightStr !== '0' && !rightStr.includes('reset')) {
                performsIntegration = true;
                if (!integrationNode) integrationNode = node;
              }
            }
          }
        }
      }

      // 2. Detect firing condition (if (v_mem >= v_thresh) ...)
      if (node.type === 'IfStatement' || node.type === 'BinaryExpression') {
        const testStr = exprToString(node.test || node).toLowerCase();
        if (
          (testStr.includes('>=') || testStr.includes('>')) &&
          (testStr.includes('thresh') || testStr.includes('v_th') || testStr.includes('threshold')) &&
          (testStr.includes('v_mem') || testStr.includes('potential') || testStr.includes('v'))
        ) {
          performsFiring = true;
          if (!firingNode) firingNode = node;
        }
      }

      // 3. Detect weight quantization cast (e.g. (int8_t)(w * 128.0f))
      if (node.type === 'CastExpression') {
        const targetType = (node.targetType || '').toLowerCase();
        if (/int8_t|int16_t|int8|int16/i.test(targetType)) {
          const exprStr = exprToString(node.expression).toLowerCase();
          if (exprStr.includes('weight') || exprStr.includes('w') || exprStr.includes('*')) {
            quantizationCasts.push({ node, targetType, exprStr });
          }
        }
      }
    });

    // Check 1: SPIKE_POTENTIAL_INTEGER_OVERFLOW
    if (performsIntegration && !hasSaturatingGuard) {
      const line = integrationNode ? (integrationNode.line || fnStartLine) : fnStartLine;
      findings.push({
        ruleId: 'C-SEC-064',
        findingType: SpikeFindingType.SPIKE_POTENTIAL_INTEGER_OVERFLOW,
        severity: 'HIGH',
        cwe: 'CWE-190',
        message: `Membrane potential integration in '${fnName}' lacks saturating arithmetic or overflow bounds guards`,
        file: filePath,
        line,
        recommendation:
          'Use saturating integer arithmetic (__builtin_add_overflow or explicit clamp(V, V_MIN, V_MAX)) to prevent membrane potential wraparound.',
      });
    }

    // Check 2: REFRACTORY_PERIOD_BYPASS
    if ((performsIntegration || performsFiring) && !hasRefractoryCheck) {
      const line = firingNode ? (firingNode.line || fnStartLine) : fnStartLine;
      findings.push({
        ruleId: 'C-SEC-064',
        findingType: SpikeFindingType.REFRACTORY_PERIOD_BYPASS,
        severity: 'HIGH',
        cwe: 'CWE-754',
        message: `Neuron execution flow in '${fnName}' omits refractory period countdown/timer guard`,
        file: filePath,
        line,
        recommendation:
          'Enforce absolute refractory period check (if (neuron->refractory_ticks > 0)) before membrane integration or spike generation.',
      });
    }

    // Check 3: MEMBRANE_RESET_OMISSION
    if (performsFiring && !hasResetLogic) {
      const line = firingNode ? (firingNode.line || fnStartLine) : fnStartLine;
      findings.push({
        ruleId: 'C-SEC-064',
        findingType: SpikeFindingType.MEMBRANE_RESET_OMISSION,
        severity: 'HIGH',
        cwe: 'CWE-682',
        message: `Spike firing path in '${fnName}' lacks membrane potential reset logic (hard reset or subtractive reset)`,
        file: filePath,
        line,
        recommendation:
          'Implement post-spike membrane potential reset (v_mem = V_RESET or v_mem -= v_threshold) to prevent unbounded accumulation.',
      });
    }

    // Check 4: SYNAPTIC_WEIGHT_QUANTIZATION_OVERFLOW
    for (const cast of quantizationCasts) {
      if (!hasSaturatingGuard) {
        findings.push({
          ruleId: 'C-SEC-064',
          findingType: SpikeFindingType.SYNAPTIC_WEIGHT_QUANTIZATION_OVERFLOW,
          severity: 'HIGH',
          cwe: 'CWE-190',
          message: `Synaptic weight quantization cast to '${cast.targetType}' in '${fnName}' lacks saturation clipping`,
          file: filePath,
          line: cast.node.line || fnStartLine,
          recommendation:
            'Employ saturated quantization functions (saturate_cast) to prevent integer truncation and sign inversion.',
        });
      }
    }

    return findings;
  }
}
