// Enterprise Heterogeneous Compute & GPU Shader Memory Bounds Subsystem: GPU Bounds Auditor
// Static Formal & Symbolic Verification of CUDA, OpenCL, and Vulkan Shared Memory Bounds and Race Hazards
// CWE-125: Out-of-bounds Read
// CWE-119: Improper Restriction of Operations within the Bounds of a Memory Buffer
// CWE-362: Concurrent Execution using Shared Resource with Improper Synchronization (Race Condition)
// OWASP: A08:2026 - Software and Data Integrity Failures
// Pure Node.js ESM - Zero third-party runtime dependencies

import { walk } from '../core/c_ast_parser.mjs';

/**
 * GPU Bounds Finding Types.
 */
export const GpuBoundsFindingType = {
  GPU_SHARED_BOUNDS_OVERFLOW: 'GPU_SHARED_BOUNDS_OVERFLOW',
  GPU_UNSYNCHRONIZED_SHARED_HAZARD: 'GPU_UNSYNCHRONIZED_SHARED_HAZARD',
  GPU_SHARED_BANK_CONFLICT_HAZARD: 'GPU_SHARED_BANK_CONFLICT_HAZARD',
};

const SHARED_MEM_DECL_PATTERNS = /(__shared__|__local\b|\bshared\b)/;
const THREAD_INDEX_PATTERNS = /(threadIdx\.[xyz]|get_local_id\s*\(\s*\d+\s*\)|gl_LocalInvocationID\.[xyz]|get_local_linear_id|tid|tx|ty|tz|local_idx|thread_id)/i;
const BARRIER_PATTERNS = /(__syncthreads\s*\(\s*\)|barrier\s*\(\s*CLK_LOCAL_MEM_FENCE\s*\)|workgroupBarrier\s*\(\s*\)|groupMemoryBarrier\s*\(\s*\)|__syncwarp\s*\()/;
const BANK_CONFLICT_STRIDE_PATTERNS = /(threadIdx\.[xyz]|tx|tid)\s*\*\s*(32|16|64)\b|(\*\s*32\b)/i;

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

export class GpuBoundsAuditor {
  constructor(options = {}) {
    this.options = options;
  }

  auditGpuBoundsAst(ast, filePath = 'anonymous.cu', context = {}) {
    const findings = [];
    const summary = {
      gpuAudited: true,
      framework: 'GENERIC_GPU',
      totalGpuBoundsViolations: 0,
      sharedBoundsOverflows: 0,
      unsynchronizedSharedHazards: 0,
      bankConflictHazards: 0,
    };

    if (!ast) return { findings, summary };

    const sourceText = context.source || '';
    const rawLines = context.lines || sourceText.split(/\r?\n/);
    const lines = rawLines.map(stripComment);

    const ext = filePath.split('.').pop()?.toLowerCase();
    if (ext === 'cu' || ext === 'cuh' || sourceText.includes('__global__') || sourceText.includes('cudaMalloc')) {
      summary.framework = 'CUDA';
    } else if (ext === 'cl' || sourceText.includes('__kernel') || sourceText.includes('CLK_LOCAL_MEM_FENCE')) {
      summary.framework = 'OPENCL';
    } else if (ext === 'comp' || ext === 'spv' || sourceText.includes('gl_LocalInvocationID') || sourceText.includes('workgroupBarrier')) {
      summary.framework = 'VULKAN_SPIRV';
    }

    // 1. AST Traversal: Track shared memory array declarations and indexing
    const sharedArrays = new Map(); // name -> { size, line, dataType }

    walkTree(ast, (node) => {
      // Look for VariableDeclaration with __shared__ or __local in dataType
      if (node.type === 'VariableDeclaration') {
        const dt = (node.dataType || '').toLowerCase();
        if (dt.includes('__shared__') || dt.includes('__local') || dt.includes('shared')) {
          for (const decl of node.declarators || []) {
            if (decl.isArray && decl.arrayDimensions && decl.arrayDimensions.length > 0) {
              const firstDim = decl.arrayDimensions[0];
              const dimVal = parseInt(firstDim.value || firstDim.raw || '0', 10);
              sharedArrays.set(decl.name, {
                size: dimVal > 0 ? dimVal : 64,
                line: node.line || 1,
                dataType: node.dataType,
              });
            }
          }
        }
      }
    });

    // Also regex scan lines for shared memory declarations if AST didn't capture full attributes
    lines.forEach((lineText, idx) => {
      const lineNo = idx + 1;
      // e.g. __shared__ float s_cache[64];
      const match = lineText.match(/(?:__shared__|__local\b)\s+([a-zA-Z0-9_]+)\s+([a-zA-Z0-9_]+)\s*\[\s*(\d+)\s*\]/);
      if (match) {
        const arrName = match[2];
        const capacity = parseInt(match[3], 10);
        if (!sharedArrays.has(arrName)) {
          sharedArrays.set(arrName, {
            size: capacity,
            line: lineNo,
            dataType: match[1],
          });
        }
      }
    });

    // 2. Audit Kernels / Functions for Bounds Overflow & Unsynchronized Hazards
    const kernelFunctions = [];
    walkTree(ast, (node) => {
      if (node.type === 'FunctionDeclaration') {
        const rt = (node.returnType || '').toLowerCase();
        const fnName = (node.name || '').toLowerCase();
        if (
          rt.includes('__global__') ||
          rt.includes('__kernel') ||
          rt.includes('kernel') ||
          fnName.includes('kernel') ||
          fnName.includes('gpu') ||
          sourceText.includes('__global__')
        ) {
          kernelFunctions.push(node);
        }
      }
    });

    // If no explicit FunctionDeclaration tagged __global__, treat the entire file as a compute unit if GPU keywords are present
    const isGpuSource =
      filePath.endsWith('.cu') ||
      filePath.endsWith('.cl') ||
      filePath.endsWith('.comp') ||
      sourceText.includes('__shared__') ||
      sourceText.includes('__global__') ||
      sourceText.includes('threadIdx') ||
      sourceText.includes('get_local_id') ||
      sourceText.includes('gl_LocalInvocationID');

    if (!isGpuSource && sharedArrays.size === 0) {
      return { findings, summary };
    }

    // 3. Inspect Shared Memory Usages
    sharedArrays.forEach((arrInfo, arrName) => {
      // Scan each line where arrName is indexed: arrName[ ... ]
      lines.forEach((lineText, idx) => {
        const lineNo = idx + 1;
        const accessRegex = new RegExp(`\\b${arrName}\\s*\\[([^\\]]+)\\]`, 'g');
        let m;
        while ((m = accessRegex.exec(lineText)) !== null) {
          const indexExpr = m[1].trim();

          // Check A: Bank Conflict Hazard (e.g. s_cache[threadIdx.x * 32])
          if (BANK_CONFLICT_STRIDE_PATTERNS.test(indexExpr) || (indexExpr.includes('* 32') || indexExpr.includes('* 16'))) {
            // Check if padding or bank conflict mitigation is used
            const hasPadding = lineText.includes('+ (tx') || lineText.includes('+ 1') || sourceText.includes('33');
            if (!hasPadding) {
              findings.push({
                type: GpuBoundsFindingType.GPU_SHARED_BANK_CONFLICT_HAZARD,
                ruleId: 'C-SEC-042',
                severity: 'HIGH',
                line: lineNo,
                column: m.index + 1,
                message: `Shared memory array '${arrName}' accessed with stride pattern '${indexExpr}' triggering 32-way warp bank conflicts and side-channel timing variations.`,
                remediation: `Introduce array padding (e.g. [32][33]) or reorganize warp memory layout to ensure stride-1 bank distribution.`,
                evidence: lineText.trim(),
                arrayName: arrName,
                capacity: arrInfo.size,
                indexExpr,
              });
              summary.bankConflictHazards++;
              summary.totalGpuBoundsViolations++;
            }
          }

          // Check B: Bounds Overflow
          if (THREAD_INDEX_PATTERNS.test(indexExpr)) {
            // Check if there is an enclosing bounds check in nearby lines
            const startCheck = Math.max(0, idx - 10);
            const contextSlice = lines.slice(startCheck, idx + 1).join('\n');
            const hasGuard =
              new RegExp(`if\\s*\\([^)]*(?:${indexExpr}|threadIdx\\.[xyz]|tid|tx)\\s*<\\s*\\d+`).test(contextSlice) ||
              new RegExp(`if\\s*\\([^)]*(?:${indexExpr}|threadIdx\\.[xyz]|tid|tx)\\s*<=\\s*\\d+`).test(contextSlice) ||
              contextSlice.includes(`if (threadIdx.x < ${arrInfo.size})`) ||
              contextSlice.includes(`if (tx < ${arrInfo.size})`) ||
              contextSlice.includes(`if (tid < ${arrInfo.size})`) ||
              indexExpr.includes(`% ${arrInfo.size}`);

            if (!hasGuard) {
              findings.push({
                type: GpuBoundsFindingType.GPU_SHARED_BOUNDS_OVERFLOW,
                ruleId: 'C-SEC-042',
                severity: 'HIGH',
                line: lineNo,
                column: m.index + 1,
                message: `Shared memory array '${arrName}' (capacity: ${arrInfo.size}) indexed with thread dimension '${indexExpr}' without workgroup bounds guard.`,
                remediation: `Wrap shared memory access with explicit workgroup bounds check: if (${indexExpr} < ${arrInfo.size}) { ... }`,
                evidence: lineText.trim(),
                arrayName: arrName,
                capacity: arrInfo.size,
                indexExpr,
              });
              summary.sharedBoundsOverflows++;
              summary.totalGpuBoundsViolations++;
            }
          }
        }
      });
    });

    // 4. Inspect Unsynchronized Shared Memory Race Hazards (Write followed by cross-thread Read without barrier)
    lines.forEach((lineText, idx) => {
      const lineNo = idx + 1;
      sharedArrays.forEach((arrInfo, arrName) => {
        // Look for write: arrName[ ... ] = ...
        const writeRegex = new RegExp(`\\b${arrName}\\s*\\[[^\\]]+\\]\\s*=[^=]`);
        if (writeRegex.test(lineText)) {
          // Look ahead in subsequent lines within the same block (up to 15 lines)
          const lookaheadLines = lines.slice(idx + 1, Math.min(lines.length, idx + 16));
          let barrierFound = false;
          let hazardLine = null;
          let hazardEvidence = '';

          for (let offset = 0; offset < lookaheadLines.length; offset++) {
            const nextL = lookaheadLines[offset];
            if (BARRIER_PATTERNS.test(nextL)) {
              barrierFound = true;
              break;
            }
            // If another thread or neighbor access reads from arrName before barrier
            const readNeighborRegex = new RegExp(`=\\s*[^;]*\\b${arrName}\\s*\\[[^\\]]*(?:\\+|\\-|offset|stride|tx\\s*\\+|tid\\s*\\+)[^\\]]*\\]`);
            if (readNeighborRegex.test(nextL)) {
              hazardLine = idx + 1 + offset + 1;
              hazardEvidence = nextL.trim();
              break;
            }
          }

          if (!barrierFound && hazardLine) {
            findings.push({
              type: GpuBoundsFindingType.GPU_UNSYNCHRONIZED_SHARED_HAZARD,
              ruleId: 'C-SEC-042',
              severity: 'HIGH',
              line: hazardLine,
              column: 1,
              message: `Shared memory cross-thread read from '${arrName}' occurs after write at line ${lineNo} without workgroup barrier synchronization (__syncthreads / barrier).`,
              remediation: `Insert '__syncthreads()' (CUDA) or 'barrier(CLK_LOCAL_MEM_FENCE)' (OpenCL) between shared memory write and subsequent cross-thread reads.`,
              evidence: hazardEvidence,
              arrayName: arrName,
              writeLine: lineNo,
              readLine: hazardLine,
            });
            summary.unsynchronizedSharedHazards++;
            summary.totalGpuBoundsViolations++;
          }
        }
      });
    });

    return { findings, summary };
  }
}
