// Enterprise Heterogeneous Compute & GPU Shader Subsystem: Subgroup Data Remnant Auditor
// Static Analysis of Cooperative Matrix Registers, Warp Shuffles, and Device Memory Zeroization
// CWE-200: Exposure of Sensitive Information to an Unauthorized Actor
// CWE-226: Sensitive Information in Resource Not Removed Before Reuse
// OWASP: A01:2026 - Broken Access Control & A02:2026 - Cryptographic Failures
// Pure Node.js ESM - Zero third-party runtime dependencies

import { walk } from '../core/c_ast_parser.mjs';

/**
 * Subgroup Leak Finding Types.
 */
export const SubgroupLeakFindingType = {
  SUBGROUP_UNINITIALIZED_REMNANT: 'SUBGROUP_UNINITIALIZED_REMNANT',
  SUBGROUP_CROSS_THREAD_LEAK: 'SUBGROUP_CROSS_THREAD_LEAK',
  GPU_DEVICE_BUFFER_NON_ZEROIZED: 'GPU_DEVICE_BUFFER_NON_ZEROIZED',
};

const COOPERATIVE_MATRIX_DECL_PATTERNS = /(?:nvcuda::)?wmma::fragment<[^>]+>\s+([a-zA-Z0-9_]+)|cooperative_matrix(?:_nv)?<[^>]+>\s+([a-zA-Z0-9_]+)/;
const WMMA_INIT_PATTERNS = /(?:nvcuda::)?wmma::fill_fragment\s*\(\s*([a-zA-Z0-9_]+)\s*,|(?:nvcuda::)?wmma::load_matrix_sync\s*\(\s*([a-zA-Z0-9_]+)\s*,/;
const SHUFFLE_PATTERNS = /(__shfl(?:_down|_up|_xor)?_sync\s*\(\s*(0x[fF]{8}|0xFFFFFFFF|0xffffffff|-1|4294967295U?)\b|sub_group_shuffle\s*\(|subgroupShuffle\s*\()/;
const DEVICE_ALLOC_PATTERNS = /(cudaMalloc\s*\(\s*(?:\(void\s*\*\*\))?&([a-zA-Z0-9_]+)\s*,|clCreateBuffer\s*\(|vkAllocateMemory\s*\()/;
const DEVICE_FREE_PATTERNS = /(cudaFree\s*\(\s*([a-zA-Z0-9_]+)\s*\)|clReleaseMemObject\s*\(\s*([a-zA-Z0-9_]+)\s*\)|vkFreeMemory\s*\([^,]+,\s*([a-zA-Z0-9_]+)\))/;
const DEVICE_MEMSET_PATTERNS = /(cudaMemset\s*\(\s*([a-zA-Z0-9_]+)\s*,\s*0\s*,|clEnqueueFillBuffer\s*\(|vkCmdFillBuffer\s*\()/;
const SENSITIVE_BUFFER_PATTERNS = /(key|secret|priv|token|aes|rsa|auth|master|hmac|cipher|plain)/i;

function stripComment(str) {
  return (str || '').replace(/\/\/.*|\/\*[\s\S]*?\*\//g, '');
}

export class SubgroupLeakAuditor {
  constructor(options = {}) {
    this.options = options;
  }

  auditSubgroupLeakAst(ast, filePath = 'anonymous.cu', context = {}) {
    const findings = [];
    const summary = {
      subgroupAudited: true,
      framework: 'GENERIC_GPU',
      totalSubgroupLeaks: 0,
      uninitializedRemnants: 0,
      crossThreadLeaks: 0,
      deviceBufferNonZeroized: 0,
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

    // 1. Audit Cooperative Matrix / Fragment Initialization
    const declaredFragments = new Map(); // name -> { line, initialized: boolean }

    lines.forEach((lineText, idx) => {
      const lineNo = idx + 1;
      const declMatch = lineText.match(COOPERATIVE_MATRIX_DECL_PATTERNS);
      if (declMatch) {
        const fragName = declMatch[1] || declMatch[2];
        if (fragName) {
          declaredFragments.set(fragName, { line: lineNo, initialized: false });
        }
      }

      // Check for initialization
      const initMatch = lineText.match(WMMA_INIT_PATTERNS);
      if (initMatch) {
        const initFrag = initMatch[1] || initMatch[2];
        if (initFrag && declaredFragments.has(initFrag)) {
          declaredFragments.get(initFrag).initialized = true;
        }
      }

      // Check for usage before initialization
      declaredFragments.forEach((info, fragName) => {
        if (!info.initialized && lineNo > info.line) {
          // If fragment is referenced in mma_sync or compute call
          const useRegex = new RegExp(`\\b(?:wmma::mma_sync|mma_sync)\\s*\\([^;]*\\b${fragName}\\b`);
          if (useRegex.test(lineText) || (lineText.includes(fragName) && lineText.includes('='))) {
            // Uninitialized fragment used
            findings.push({
              type: SubgroupLeakFindingType.SUBGROUP_UNINITIALIZED_REMNANT,
              ruleId: 'C-SEC-043',
              severity: 'HIGH',
              line: lineNo,
              column: 1,
              message: `Cooperative matrix fragment '${fragName}' (declared at line ${info.line}) is consumed in subgroup computation without prior zeroization or explicit load initialization.`,
              remediation: `Initialize fragment via 'nvcuda::wmma::fill_fragment(${fragName}, 0.0f)' before arithmetic operations to eliminate data remnants from prior GPU tenant executions.`,
              evidence: lineText.trim(),
              fragmentName: fragName,
              declLine: info.line,
            });
            summary.uninitializedRemnants++;
            summary.totalSubgroupLeaks++;
            info.initialized = true; // Avoid duplicate reports for same fragment
          }
        }
      });
    });

    // 2. Audit Warp Shuffle Cross-Thread Leak with Unchecked Masks
    lines.forEach((lineText, idx) => {
      const lineNo = idx + 1;
      const shflMatch = lineText.match(SHUFFLE_PATTERNS);
      if (shflMatch) {
        // If full mask 0xFFFFFFFF is used, check if guarded by activemask() or if branch divergence exists
        const maskLiteral = shflMatch[2];
        const hasActiveMask = sourceText.includes('__activemask()') || sourceText.includes('ballot_sync');
        const isDivergent =
          sourceText.includes('if (') ||
          sourceText.includes('if(') ||
          lineText.includes('if');

        if (maskLiteral && (maskLiteral.includes('0xFFFFFFFF') || maskLiteral.includes('0xffffffff'))) {
          // Check if secret data is being shuffled
          const isSecretShfl = SENSITIVE_BUFFER_PATTERNS.test(lineText);
          if (!hasActiveMask || isSecretShfl) {
            findings.push({
              type: SubgroupLeakFindingType.SUBGROUP_CROSS_THREAD_LEAK,
              ruleId: 'C-SEC-043',
              severity: 'HIGH',
              line: lineNo,
              column: 1,
              message: `Warp shuffle primitive invoked with unconditional full mask '${maskLiteral}' without dynamic active thread masking (__activemask()), risking cross-thread register remnant exposure.`,
              remediation: `Query dynamic lane mask via '__activemask()' and clamp shuffle targets to active lanes: unsigned int mask = __activemask(); __shfl_down_sync(mask, val, delta);`,
              evidence: lineText.trim(),
              maskUsed: maskLiteral,
            });
            summary.crossThreadLeaks++;
            summary.totalSubgroupLeaks++;
          }
        }
      }
    });

    // 3. Audit GPU Device Buffer Zeroization Before Free
    const allocatedDeviceBuffers = new Map(); // bufName -> { line, isSensitive: boolean, zeroized: boolean }

    lines.forEach((lineText, idx) => {
      const lineNo = idx + 1;
      const allocMatch = lineText.match(DEVICE_ALLOC_PATTERNS);
      if (allocMatch) {
        const bufName = allocMatch[2] || 'device_buf';
        const isSensitive = SENSITIVE_BUFFER_PATTERNS.test(bufName) || SENSITIVE_BUFFER_PATTERNS.test(lineText);
        allocatedDeviceBuffers.set(bufName, {
          line: lineNo,
          isSensitive,
          zeroized: false,
        });
      }

      // Check for zero-wipe: cudaMemset(d_key, 0, ...)
      const memsetMatch = lineText.match(DEVICE_MEMSET_PATTERNS);
      if (memsetMatch) {
        const wipedBuf = memsetMatch[2];
        if (wipedBuf && allocatedDeviceBuffers.has(wipedBuf)) {
          allocatedDeviceBuffers.get(wipedBuf).zeroized = true;
        }
      }

      // Check for free: cudaFree(d_key)
      const freeMatch = lineText.match(DEVICE_FREE_PATTERNS);
      if (freeMatch) {
        const freedBuf = freeMatch[2] || freeMatch[3] || freeMatch[4];
        if (freedBuf && allocatedDeviceBuffers.has(freedBuf)) {
          const info = allocatedDeviceBuffers.get(freedBuf);
          if (info.isSensitive && !info.zeroized) {
            findings.push({
              type: SubgroupLeakFindingType.GPU_DEVICE_BUFFER_NON_ZEROIZED,
              ruleId: 'C-SEC-043',
              severity: 'HIGH',
              line: lineNo,
              column: 1,
              message: `Sensitive GPU device buffer '${freedBuf}' (allocated at line ${info.line}) is deallocated via cudaFree/clReleaseMemObject without prior memory zeroization (cudaMemset).`,
              remediation: `Wipe device VRAM prior to release: cudaMemset(${freedBuf}, 0, sizeBytes); cudaDeviceSynchronize(); cudaFree(${freedBuf});`,
              evidence: lineText.trim(),
              bufferName: freedBuf,
              allocLine: info.line,
            });
            summary.deviceBufferNonZeroized++;
            summary.totalSubgroupLeaks++;
          }
        }
      }
    });

    return { findings, summary };
  }
}
