// Enterprise Neural Weights & AI Model Sandboxing Subsystem: Neural Kernel Formal Bounds Auditor
// Static Formal Verification of C/C++ Tensor Operator Kernels, Bounded Strides, and SMT Invariants
// CWE-129: Improper Validation of Array Index
// CWE-119: Improper Restriction of Operations within the Bounds of a Memory Buffer
// CWE-190: Integer Overflow or Wraparound
// OWASP: A08:2026 - Software and Data Integrity Failures
// Pure Node.js ESM - Zero third-party runtime dependencies

import { walk } from '../core/c_ast_parser.mjs';

/**
 * Neural Kernel Finding Types.
 */
export const NeuralKernelFindingType = {
  NEURAL_KERNEL_UNBOUNDED_STRIDE: 'NEURAL_KERNEL_UNBOUNDED_STRIDE',
  NEURAL_KERNEL_UNPROVEN_INDEX: 'NEURAL_KERNEL_UNPROVEN_INDEX',
  NEURAL_KERNEL_REDUCTION_OVERFLOW: 'NEURAL_KERNEL_REDUCTION_OVERFLOW',
};

const TENSOR_KERNEL_PATTERNS = /conv2d|matmul|gemm|depthwise|maxpool|avgpool|softmax|quantized_matmul|layer_norm|batch_norm|tensor_kernel|tensor_op|operator_kernel|forward_kernel|activation_kernel/i;
const STRIDE_VAR_PATTERNS = /stride|step|dilation|stride_h|stride_w|stride_x|stride_y|hop_size/i;
const STRIDE_BOUND_GUARDS = /assert\s*\(.*(stride|dilation|step).*(<=|<|>|==).*MAX_STRIDE.*\)|assert\s*\(.*(stride|dilation|step)\s*>\s*0.*\)|static_assert|assert_bound|if\s*\(.*(stride|dilation|step)\s*(<=|<= 0|>|==).*\)\s*(return|goto|break)/i;
const CAPACITY_CHECK_PATTERNS = /assert\s*\(.*(idx|index|offset|flat_idx).*(<|<=).*(capacity|size|numel|max_elements|tensor_size).*\)|if\s*\(.*(idx|index|offset|flat_idx).*(>=|>|==).*(capacity|size|numel|max_elements).*\)\s*(return|goto|break)|__builtin_mul_overflow|SMT_ASSERT_BOUND/i;
const REDUCTION_BOUND_PATTERNS = /assert\s*\(.*(k|K|reduction_dim|reduce_size|channels).*(<|<=).*(K_MAX|MAX_REDUCTION|in_channels).*\)|if\s*\(.*(k|K|reduction_dim).*(>=|>).*\)\s*(return|break)|assert_reduction_bounds/i;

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
  return '';
}

export class NeuralKernelAuditor {
  constructor(options = {}) {
    this.options = options;
  }

  auditNeuralKernelAst(ast, filePath = 'anonymous.c', context = {}) {
    const findings = [];
    const summary = {
      neuralKernelAudited: true,
      totalKernelViolations: 0,
      unboundedStrideViolations: 0,
      unprovenIndexViolations: 0,
      reductionOverflowViolations: 0,
    };

    if (!ast) return { findings, summary };

    const sourceText = context.source || '';
    const rawLines = context.lines || sourceText.split(/\r?\n/);
    const lines = rawLines.map(stripComment);

    const functions = [];
    walkTree(ast, (node) => {
      if (node.type === 'FunctionDeclaration') {
        functions.push(node);
      }
    });

    for (const fn of functions) {
      const fnName = fn.name || 'anonymous_fn';
      const fnStartLine = fn.line || 1;
      const fnEndLine = fn.endLine || (fnStartLine + 150);

      const isKernelContext = TENSOR_KERNEL_PATTERNS.test(fnName) ||
        /tensor|kernel|stride|dim|shape|matrix|gemm|conv/i.test(fnName);

      if (!isKernelContext) continue;

      let fnHasStrideGuard = false;
      let fnHasCapacityGuard = false;
      let fnHasReductionGuard = false;

      for (let l = Math.max(0, fnStartLine - 1); l < Math.min(lines.length, fnEndLine); l++) {
        const lineText = lines[l];
        if (STRIDE_BOUND_GUARDS.test(lineText)) fnHasStrideGuard = true;
        if (CAPACITY_CHECK_PATTERNS.test(lineText)) fnHasCapacityGuard = true;
        if (REDUCTION_BOUND_PATTERNS.test(lineText)) fnHasReductionGuard = true;
      }

      // 1. Audit Unbounded Loop Strides
      walkTree(fn, (node) => {
        if (node.type === 'ForStatement') {
          const updateStr = exprToString(node.update);
          const initStr = exprToString(node.init);
          const testStr = exprToString(node.test);

          if (STRIDE_VAR_PATTERNS.test(updateStr) || STRIDE_VAR_PATTERNS.test(testStr) || STRIDE_VAR_PATTERNS.test(initStr)) {
            const nodeLine = node.line || fnStartLine;
            let hasLocalGuard = fnHasStrideGuard;

            for (let i = Math.max(0, nodeLine - 8); i < Math.min(lines.length, nodeLine + 5); i++) {
              if (lines[i] && STRIDE_BOUND_GUARDS.test(lines[i])) {
                hasLocalGuard = true;
                break;
              }
            }

            if (!hasLocalGuard) {
              summary.unboundedStrideViolations++;
              findings.push({
                ruleId: 'C-SEC-052',
                title: 'Neural Kernel Formal Bound Invariant Violation & Unbounded Stride Hazard',
                findingType: NeuralKernelFindingType.NEURAL_KERNEL_UNBOUNDED_STRIDE,
                severity: 'HIGH',
                cwe: 'CWE-129',
                owasp: 'A08:2026 - Software and Data Integrity Failures',
                cvss: {
                  score: 8.6,
                  severity: 'HIGH',
                  vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H',
                },
                file: filePath,
                line: nodeLine,
                function: fnName,
                message: `Tensor operator kernel '${fnName}' contains loop with variable stride '${updateStr || testStr}' lacking compile-time bounded assertion (e.g. assert(stride > 0 && stride <= MAX_STRIDE)). Unbounded or negative strides allow out-of-bounds memory reading/writing across multidimensional tensor layouts.`,
              });
            }
          }
        }
      });

      // 2. Audit Unproven Multidimensional Flat Buffer Indexing
      walkTree(fn, (node) => {
        if (node.type === 'BinaryExpression' && (node.operator === '+' || node.operator === '*')) {
          const exprStr = exprToString(node);
          // Look for multidimensional index patterns: (h * width + w) or (b * C + c) * H * W or row * lda + col
          const isMultiDimIndex = /(\w+\s*\*\s*(width|W|lda|stride|stride_\w+|channels|K|ne\[\d+\])\s*\+\s*\w+)|(\w+\s*\*\s*\w+\s*\*\s*\w+)/i.test(exprStr);
          if (isMultiDimIndex) {
            const nodeLine = node.line || fnStartLine;
            let hasLocalCapacityGuard = fnHasCapacityGuard;

            for (let i = Math.max(0, nodeLine - 8); i < Math.min(lines.length, nodeLine + 8); i++) {
              if (lines[i] && CAPACITY_CHECK_PATTERNS.test(lines[i])) {
                hasLocalCapacityGuard = true;
                break;
              }
            }

            if (!hasLocalCapacityGuard) {
              const existing = findings.find(
                (f) => f.line === nodeLine && f.findingType === NeuralKernelFindingType.NEURAL_KERNEL_UNPROVEN_INDEX
              );
              if (!existing) {
                summary.unprovenIndexViolations++;
                findings.push({
                  ruleId: 'C-SEC-052',
                  title: 'Neural Kernel Formal Bound Invariant Violation & Unbounded Stride Hazard',
                  findingType: NeuralKernelFindingType.NEURAL_KERNEL_UNPROVEN_INDEX,
                  severity: 'HIGH',
                  cwe: 'CWE-119',
                  owasp: 'A08:2026 - Software and Data Integrity Failures',
                  cvss: {
                    score: 8.4,
                    severity: 'HIGH',
                    vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H',
                  },
                  file: filePath,
                  line: nodeLine,
                  function: fnName,
                  message: `Multidimensional tensor flat index computation '${exprStr}' in kernel '${fnName}' dereferences linear buffer without formal SMT-proven capacity check (e.g. assert(flat_index < capacity) or checked multiplication). Out-of-bounds buffer dereference can corrupt adjacent activations or leak model weights.`,
                });
              }
            }
          }
        }
      });

      // 3. Audit Reduction Loop Invariants & Accumulator Overflow
      walkTree(fn, (node) => {
        if (node.type === 'ForStatement') {
          const testStr = exprToString(node.test);
          const initStr = exprToString(node.init);
          // Look for reduction loop: k < K or c < in_channels or r < reduction_len
          const isReductionLoop = /(k\s*<\s*K)|(c\s*<\s*channels)|(r\s*<\s*reduction)|(kd\s*<\s*kernel_dim)/i.test(testStr);
          if (isReductionLoop && (fnName.includes('matmul') || fnName.includes('gemm') || fnName.includes('conv') || fnName.includes('reduce'))) {
            const nodeLine = node.line || fnStartLine;
            let hasLocalReductionGuard = fnHasReductionGuard;

            for (let i = Math.max(0, nodeLine - 8); i < Math.min(lines.length, nodeLine + 5); i++) {
              if (lines[i] && REDUCTION_BOUND_PATTERNS.test(lines[i])) {
                hasLocalReductionGuard = true;
                break;
              }
            }

            if (!hasLocalReductionGuard) {
              const existing = findings.find(
                (f) => f.line === nodeLine && f.findingType === NeuralKernelFindingType.NEURAL_KERNEL_REDUCTION_OVERFLOW
              );
              if (!existing) {
                summary.reductionOverflowViolations++;
                findings.push({
                  ruleId: 'C-SEC-052',
                  title: 'Neural Kernel Formal Bound Invariant Violation & Unbounded Stride Hazard',
                  findingType: NeuralKernelFindingType.NEURAL_KERNEL_REDUCTION_OVERFLOW,
                  severity: 'MEDIUM',
                  cwe: 'CWE-190',
                  owasp: 'A08:2026 - Software and Data Integrity Failures',
                  cvss: {
                    score: 7.5,
                    severity: 'HIGH',
                    vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:H/A:N',
                  },
                  file: filePath,
                  line: nodeLine,
                  function: fnName,
                  message: `Reduction accumulation loop '${testStr}' in operator '${fnName}' lacks invariant bound assertions on reduction dimension. Large reduction sizes can overflow accumulator registers or exceed linear buffer allocations.`,
                });
              }
            }
          }
        }
      });
    }

    summary.totalKernelViolations = findings.length;
    return { findings, summary };
  }
}
