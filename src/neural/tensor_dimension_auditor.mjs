// Enterprise Neural Weights & AI Model Sandboxing Subsystem: Tensor Dimension Auditor
// Static Analysis of Embedded ONNX, GGUF, TensorRT, and C/C++ Neural Runtime Memory Layouts
// CWE-190: Integer Overflow or Wraparound
// CWE-789: Memory Allocation with Excessive Size Value
// CWE-125: Out-of-bounds Read (Adversarial Dequantization)
// OWASP: A08:2026 - Software and Data Integrity Failures
// Pure Node.js ESM - Zero third-party runtime dependencies

import { walk } from '../core/c_ast_parser.mjs';

/**
 * Tensor Dimension & Neural Finding Types.
 */
export const TensorDimFindingType = {
  NEURAL_TENSOR_DIM_OVERFLOW: 'NEURAL_TENSOR_DIM_OVERFLOW',
  NEURAL_QUANTIZATION_STRIDE_OVERFLOW: 'NEURAL_QUANTIZATION_STRIDE_OVERFLOW',
  NEURAL_ADVERSARIAL_DEQUANT_OOB: 'NEURAL_ADVERSARIAL_DEQUANT_OOB',
};

/**
 * AI Framework Types.
 */
export const AiFrameworkType = {
  ONNX: 'ONNX',
  GGUF: 'GGUF',
  TENSORRT: 'TENSORRT',
  TFLITE: 'TFLITE',
  GENERIC_AI: 'GENERIC_AI',
};

const AI_FRAMEWORK_PATTERNS = {
  ONNX: /onnx|ort_|ortapi|ortmemoryinfo|ortvalue|ortsession/i,
  GGUF: /gguf|ggml|llama_model|llama_context|block_q4|block_q8|quantize_row/i,
  TENSORRT: /nvinfer|tensorrt|iplugin|cudnn|cublas|icudaengine/i,
  TFLITE: /tflite|tflitetensor|tflitecontext|flatbuffers/i,
  GENERIC_AI: /tensor|weight|layer|dimension|shape|strides|batch_size|channels|kernel_size|feature_map/i,
};

const TENSOR_DIM_NAMES = /batch|channel|height|width|dims?|shape|ne|n_elements|stride|tensor_len|tensor_size|features|hidden_dim|seq_len|num_tokens|head_size|vocab_size/i;
const ALLOC_FUNC_NAMES = /^(malloc|calloc|realloc|cudaMalloc|cudaMallocManaged|ggml_new_tensor|OrtCreateTensor|OrtCreateTensorWithData|AllocatePersistentBuffer)$/;
const OVERFLOW_GUARD_PATTERNS = /__builtin_mul_overflow|__builtin_add_overflow|SIZE_MAX|INT_MAX|UINT64_MAX|checked_mul|checked_tensor_alloc|safe_mul/i;
const QUANTIZATION_PATTERNS = /quant|dequant|block_q|qk_k|qk4|qk8|n_blocks|bits_per_weight|block_size/i;
const DEQUANT_TABLE_PATTERNS = /dequant_table|dequant_lut|codebook|weight_lut|quant_lut|scale_table/i;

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
  if (node.type === 'SizeofExpression') {
    const argStr = node.argument ? (node.argument.value || exprToString(node.argument)) : '';
    return `sizeof(${argStr})`;
  }
  return '';
}

function collectMultiplicationOperands(node, operands = []) {
  if (!node) return operands;
  if (node.type === 'BinaryExpression' && node.operator === '*') {
    collectMultiplicationOperands(node.left, operands);
    collectMultiplicationOperands(node.right, operands);
  } else {
    operands.push(node);
  }
  return operands;
}

export class TensorDimensionAuditor {
  constructor(options = {}) {
    this.options = options;
  }

  detectAiFramework(ast, sourceText = '') {
    if (AI_FRAMEWORK_PATTERNS.ONNX.test(sourceText)) return AiFrameworkType.ONNX;
    if (AI_FRAMEWORK_PATTERNS.GGUF.test(sourceText)) return AiFrameworkType.GGUF;
    if (AI_FRAMEWORK_PATTERNS.TENSORRT.test(sourceText)) return AiFrameworkType.TENSORRT;
    if (AI_FRAMEWORK_PATTERNS.TFLITE.test(sourceText)) return AiFrameworkType.TFLITE;
    if (AI_FRAMEWORK_PATTERNS.GENERIC_AI.test(sourceText)) return AiFrameworkType.GENERIC_AI;
    return null;
  }

  auditTensorDimensionsAst(ast, filePath = 'anonymous.c', context = {}) {
    const findings = [];
    const summary = {
      aiFrameworkDetected: null,
      totalTensorViolations: 0,
      tensorDimOverflowViolations: 0,
      quantizationStrideViolations: 0,
      adversarialDequantViolations: 0,
    };

    if (!ast) return { findings, summary };

    const sourceText = context.source || '';
    const rawLines = context.lines || sourceText.split(/\r?\n/);
    const lines = rawLines.map(stripComment);
    const framework = this.detectAiFramework(ast, sourceText);
    summary.aiFrameworkDetected = framework;

    // Filter by framework option if requested
    if (this.options.aiFramework && this.options.aiFramework.toUpperCase() !== 'ALL' && framework) {
      if (this.options.aiFramework.toUpperCase() !== framework) {
        return { findings, summary };
      }
    }

    const functions = [];
    walkTree(ast, (node) => {
      if (node.type === 'FunctionDeclaration') {
        functions.push(node);
      }
    });

    for (const fn of functions) {
      const fnName = fn.name || 'anonymous_fn';
      const fnStartLine = fn.line || 1;
      const fnEndLine = fn.endLine || (fnStartLine + 100);

      // Check if function has any overflow guards
      let fnHasOverflowGuards = false;
      for (let l = Math.max(0, fnStartLine - 1); l < Math.min(lines.length, fnEndLine); l++) {
        if (OVERFLOW_GUARD_PATTERNS.test(lines[l])) {
          fnHasOverflowGuards = true;
          break;
        }
      }

      const checkMultiplication = (targetVar, expr, nodeLine) => {
        if (!expr || expr.type !== 'BinaryExpression' || expr.operator !== '*') return;
        const operands = collectMultiplicationOperands(expr);
        if (operands.length < 2) return;

        const operandStrs = operands.map(exprToString);
        const hasTensorDim = operandStrs.some((s) => TENSOR_DIM_NAMES.test(s));
        if (!hasTensorDim) return;

        let hasLocalGuard = fnHasOverflowGuards;
        for (let i = Math.max(0, nodeLine - 8); i < Math.min(lines.length, nodeLine + 5); i++) {
          if (lines[i] && OVERFLOW_GUARD_PATTERNS.test(lines[i])) {
            hasLocalGuard = true;
            break;
          }
        }

        if (!hasLocalGuard) {
          const existing = findings.find((f) => f.line === nodeLine && f.ruleId === 'C-SEC-038');
          if (!existing) {
            summary.tensorDimOverflowViolations++;
            findings.push({
              ruleId: 'C-SEC-038',
              title: 'Neural Weight Tensor Dimension Integer Overflow',
              findingType: TensorDimFindingType.NEURAL_TENSOR_DIM_OVERFLOW,
              severity: 'HIGH',
              cwe: 'CWE-190',
              owasp: 'A08:2026 - Software and Data Integrity Failures',
              cvss: {
                score: 8.8,
                severity: 'HIGH',
                vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H',
              },
              file: filePath,
              line: nodeLine,
              function: fnName,
              framework: framework || 'GENERIC_AI',
              message: `Tensor dimension computation for '${targetVar || 'tensor'}' multiplies dimension factors (${operandStrs.join(' * ')}) without integer overflow check (__builtin_mul_overflow). Malicious model dimensions can cause integer wrap-around and heap overflow.`,
            });
          }
        }
      };

      walkTree(fn, (node) => {
        // 1. Direct allocation: malloc(batch * channels * ...)
        if (node.type === 'CallExpression') {
          const calleeName = node.callee?.name || exprToString(node.callee);
          if (ALLOC_FUNC_NAMES.test(calleeName)) {
            const rawArgs = node.args || node.arguments || [];
            const allocArg = rawArgs[0];
            if (allocArg) {
              checkMultiplication(calleeName, allocArg, node.line || fnStartLine);
            }
          }
        }

        // 2. Variable declaration with multiplication: size_t total_bytes = batch * channels * ...
        if (node.type === 'VariableDeclaration' && Array.isArray(node.declarators)) {
          for (const decl of node.declarators) {
            if (decl.init) {
              const nodeLine = decl.line || node.line || fnStartLine;
              // Check if quantization stride
              const strRepr = exprToString(decl.init);
              if (QUANTIZATION_PATTERNS.test(strRepr) && (/sizeof|block|uint32|uint8|float/i.test(strRepr) || /n_blocks/i.test(decl.name))) {
                let hasAlignmentOrOverflowCheck = fnHasOverflowGuards;
                for (let i = Math.max(0, nodeLine - 8); i < Math.min(lines.length, nodeLine + 6); i++) {
                  if (lines[i] && (lines[i].includes('%') || OVERFLOW_GUARD_PATTERNS.test(lines[i]) || lines[i].includes('align'))) {
                    hasAlignmentOrOverflowCheck = true;
                    break;
                  }
                }
                if (!hasAlignmentOrOverflowCheck) {
                  summary.quantizationStrideViolations++;
                  findings.push({
                    ruleId: 'C-SEC-038',
                    title: 'Neural Weight Quantization Stride Alignment & Overflow Defect',
                    findingType: TensorDimFindingType.NEURAL_QUANTIZATION_STRIDE_OVERFLOW,
                    severity: 'HIGH',
                    cwe: 'CWE-190',
                    owasp: 'A08:2026 - Software and Data Integrity Failures',
                    cvss: {
                      score: 8.5,
                      severity: 'HIGH',
                      vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N',
                    },
                    file: filePath,
                    line: nodeLine,
                    function: fnName,
                    framework: framework || 'GENERIC_AI',
                    message: `Quantization block stride computation '${strRepr}' lacks tensor element alignment validation (n_elements % block_size == 0) and overflow protection, leading to partial block memory corruption.`,
                  });
                  continue;
                }
              }

              checkMultiplication(decl.name, decl.init, nodeLine);
            }
          }
        }

        // 3. Assignment expression with multiplication: total_bytes = batch * channels * ...
        if (node.type === 'AssignmentExpression') {
          const nodeLine = node.line || fnStartLine;
          checkMultiplication(exprToString(node.left), node.right, nodeLine);
        }

        // 4. Adversarial Dequantization Table / Codebook Access without Masking
        if (node.type === 'ArrayAccessExpression') {
          const objStr = exprToString(node.object);
          if (DEQUANT_TABLE_PATTERNS.test(objStr)) {
            const indexStr = exprToString(node.index);
            const nodeLine = node.line || fnStartLine;

            let isMasked = false;
            if (node.index) {
              if (node.index.type === 'BinaryExpression' && node.index.operator === '&') isMasked = true;
              if (indexStr.includes('&') || indexStr.includes('0x') || /mask/i.test(indexStr)) isMasked = true;
            }

            if (!isMasked) {
              for (let i = Math.max(0, nodeLine - 8); i < nodeLine; i++) {
                if (lines[i] && (lines[i].includes('&') || lines[i].includes('clamp') || lines[i].includes('<') || lines[i].includes('>'))) {
                  isMasked = true;
                  break;
                }
              }
            }

            if (!isMasked) {
              summary.adversarialDequantViolations++;
              findings.push({
                ruleId: 'C-SEC-038',
                title: 'Adversarial Weight Perturbation Dequantization Out-of-Bounds',
                findingType: TensorDimFindingType.NEURAL_ADVERSARIAL_DEQUANT_OOB,
                severity: 'HIGH',
                cwe: 'CWE-125',
                owasp: 'A08:2026 - Software and Data Integrity Failures',
                cvss: {
                  score: 8.2,
                  severity: 'HIGH',
                  vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:H',
                },
                file: filePath,
                line: nodeLine,
                function: fnName,
                framework: framework || 'GENERIC_AI',
                message: `Dequantization lookup in '${objStr}[${indexStr}]' accesses codebook without bitmasking or boundary clamping. Adversarial quantized weights can trigger out-of-bounds heap reading.`,
              });
            }
          }
        }
      });
    }

    summary.totalTensorViolations = findings.length;
    return { findings, summary };
  }
}
