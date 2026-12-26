// Enterprise Neural Weights & AI Model Sandboxing Subsystem: Tensor Sandbox Non-Interference Auditor
// Static Analysis of Tensor Execution Non-Interference, Workspace Isolation, and Pointer Disjointness
// CWE-862: Missing Authorization
// CWE-668: Exposure of Resource to Wrong Sphere
// CWE-200: Exposure of Sensitive Information to an Unauthorized Actor
// OWASP: A01:2026 - Broken Access Control & A05:2026 - Security Misconfiguration
// Pure Node.js ESM - Zero third-party runtime dependencies

import { walk } from '../core/c_ast_parser.mjs';

/**
 * Tensor Non-Interference Finding Types.
 */
export const TensorNonInterferenceFindingType = {
  TENSOR_NON_INTERFERENCE_POINTER_ALIAS: 'TENSOR_NON_INTERFERENCE_POINTER_ALIAS',
  TENSOR_SHARED_WORKSPACE_CONTAMINATION: 'TENSOR_SHARED_WORKSPACE_CONTAMINATION',
  TENSOR_SANDBOX_SIDE_CHANNEL_LEAK: 'TENSOR_SANDBOX_SIDE_CHANNEL_LEAK',
};

const TENSOR_OP_FUNC_PATTERNS = /tensor_|kernel_|operator_|infer_|forward_|gemm|matmul|conv2d|layer_/i;
const POINTER_PARAM_PATTERNS = /(\w+\s*\*\s*(restrict\s+)?(in|input|src|a|b|weights?|out|output|dst|res|c)\b)|(\bai_tensor_t\s*\*\s*)/i;
const RESTRICT_KEYWORD = /\brestrict\b/;
const DISJOINT_ASSERT_PATTERNS = /assert\s*\(.*(is_disjoint|assert_disjoint|disjoint|no_alias).*\)|assert\s*\(.*(\+\s*(size|len|elements|bytes)\s*<=\s*|!=\s*|\|\s*\|\s*).*\)|check_disjoint|validate_tensor_disjoint/i;
const STATIC_WORKSPACE_PATTERNS = /(static\s+(float|double|uint8_t|int32_t|int|char|void)\s+\*?\s*(scratchpad|workspace|temp_buf|shared_buf|arena|interm_buf)\[\d+\])|(static\s+float\s+workspace\[\d+\])/i;
const THREAD_LOCAL_PATTERNS = /_Thread_local|__thread|thread_local|per_tenant|arena_t/i;
const SCRUB_ZEROIZE_PATTERNS = /memset_s|memzero_explicit|zeroize_arena|ai_scrub_scratchpad|clear_workspace/i;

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

export class TensorSandboxAuditor {
  constructor(options = {}) {
    this.options = options;
  }

  auditTensorSandboxAst(ast, filePath = 'anonymous.c', context = {}) {
    const findings = [];
    const summary = {
      tensorSandboxAudited: true,
      totalNonInterferenceViolations: 0,
      pointerAliasViolations: 0,
      sharedWorkspaceViolations: 0,
      sideChannelLeakViolations: 0,
    };

    if (!ast) return { findings, summary };

    const sourceText = context.source || '';
    const rawLines = context.lines || sourceText.split(/\r?\n/);
    const lines = rawLines.map(stripComment);

    // 1. Audit Global / Static Shared Workspace Contamination
    for (let l = 0; l < lines.length; l++) {
      const lineText = lines[l];
      if (STATIC_WORKSPACE_PATTERNS.test(lineText) && !THREAD_LOCAL_PATTERNS.test(lineText)) {
        summary.sharedWorkspaceViolations++;
        findings.push({
          ruleId: 'C-SEC-053',
          title: 'Tensor Execution Non-Interference Failure & Workspace Aliasing Defect',
          findingType: TensorNonInterferenceFindingType.TENSOR_SHARED_WORKSPACE_CONTAMINATION,
          severity: 'HIGH',
          cwe: 'CWE-668',
          owasp: 'A05:2026 - Security Misconfiguration',
          cvss: {
            score: 8.6,
            severity: 'HIGH',
            vector: 'CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:N',
          },
          file: filePath,
          line: l + 1,
          message: `Shared static mutable tensor scratchpad buffer '${lineText.trim()}' is accessible across kernel executions without thread-local isolation (_Thread_local) or per-tenant arena scoping. Multi-tenant or concurrent model inferences will suffer data race hazards and cross-tenant activation contamination.`,
        });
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
      const fnEndLine = fn.endLine || (fnStartLine + 150);

      const isTensorOp = TENSOR_OP_FUNC_PATTERNS.test(fnName) ||
        /tensor|operator|infer|kernel|gemm|conv|layer/i.test(fnName);

      if (!isTensorOp) continue;

      let fnHasDisjointGuard = false;
      let fnHasScrubGuard = false;

      for (let l = Math.max(0, fnStartLine - 1); l < Math.min(lines.length, fnEndLine); l++) {
        const lineText = lines[l];
        if (DISJOINT_ASSERT_PATTERNS.test(lineText)) fnHasDisjointGuard = true;
        if (SCRUB_ZEROIZE_PATTERNS.test(lineText)) fnHasScrubGuard = true;
      }

      // Check function parameter signature for pointer aliasing
      const fnDeclHeader = lines[fnStartLine - 1] || '';
      let hasRestrictOnPointers = false;
      if (RESTRICT_KEYWORD.test(fnDeclHeader)) {
        hasRestrictOnPointers = true;
      }

      const rawParams = fn.params || fn.parameters || [];
      const ptrParamCount = rawParams.filter((p) => {
        const paramStr = typeof p === 'string' ? p : (p.name || exprToString(p));
        return POINTER_PARAM_PATTERNS.test(paramStr) || (p.isPointer || p.type?.includes('*'));
      }).length;

      // 2. Audit Pointer Aliasing between Input and Output Tensors
      if ((ptrParamCount >= 2 || /in.*out|src.*dst|a.*b.*c/i.test(fnDeclHeader)) &&
          !hasRestrictOnPointers && !fnHasDisjointGuard) {
        summary.pointerAliasViolations++;
        findings.push({
          ruleId: 'C-SEC-053',
          title: 'Tensor Execution Non-Interference Failure & Workspace Aliasing Defect',
          findingType: TensorNonInterferenceFindingType.TENSOR_NON_INTERFERENCE_POINTER_ALIAS,
          severity: 'HIGH',
          cwe: 'CWE-862',
          owasp: 'A01:2026 - Broken Access Control',
          cvss: {
            score: 8.9,
            severity: 'HIGH',
            vector: 'CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:N',
          },
          file: filePath,
          line: fnStartLine,
          function: fnName,
          message: `Tensor operator '${fnName}' accepts multiple tensor buffers without C99/C11 'restrict' qualifiers or runtime disjointness verification (assert_disjoint(input, output, size)). In-place pointer aliasing allows concurrent or sequential passes to overwrite unread weights or activations, causing severe non-interference violations.`,
        });
      }

      // 3. Audit Side-Channel Leakage & Unscrubbed Scratchpad State
      walkTree(fn, (node) => {
        if (node.type === 'IfStatement') {
          const testStr = exprToString(node.test);
          // Look for secret weight or sensitive activation branch in sensitive layer
          if (/weight\[|secret_weight|quant_val|bias\[|embed\[/i.test(testStr)) {
            const nodeLine = node.line || fnStartLine;
            summary.sideChannelLeakViolations++;
            findings.push({
              ruleId: 'C-SEC-053',
              title: 'Tensor Execution Non-Interference Failure & Workspace Aliasing Defect',
              findingType: TensorNonInterferenceFindingType.TENSOR_SANDBOX_SIDE_CHANNEL_LEAK,
              severity: 'MEDIUM',
              cwe: 'CWE-200',
              owasp: 'A05:2026 - Security Misconfiguration',
              cvss: {
                score: 6.8,
                severity: 'MEDIUM',
                vector: 'CVSS:3.1/AV:L/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N',
              },
              file: filePath,
              line: nodeLine,
              function: fnName,
              message: `Conditional branch '${testStr}' in tensor kernel '${fnName}' branches directly on sensitive model weight/activation data without constant-time/oblivious execution bounds. Microarchitectural cache timing side-channels can leak proprietary model weights.`,
            });
          }
        }
      });
    }

    summary.totalNonInterferenceViolations = findings.length;
    return { findings, summary };
  }
}
