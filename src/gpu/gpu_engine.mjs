// Enterprise Heterogeneous Compute & GPU Shader Subsystem: Coordinator & Remediation Synthesizer
// Coordinates GPU Bounds Verification, Subgroup Leak Auditing, and Compilable C/CUDA Synthesis
// Pure Node.js ESM - Zero third-party runtime dependencies

import { GpuBoundsAuditor, GpuBoundsFindingType } from './gpu_bounds_auditor.mjs';
import { SubgroupLeakAuditor, SubgroupLeakFindingType } from './subgroup_leak_auditor.mjs';

/**
 * GPU Framework Types.
 */
export const GpuFrameworkType = {
  CUDA: 'CUDA',
  OPENCL: 'OPENCL',
  VULKAN_SPIRV: 'VULKAN_SPIRV',
  METAL: 'METAL',
  GENERIC_GPU: 'GENERIC_GPU',
};

export class GpuSafetyEngine {
  constructor(options = {}) {
    this.options = options;
    this.boundsAuditor = new GpuBoundsAuditor(options);
    this.subgroupAuditor = new SubgroupLeakAuditor(options);
  }

  classifyFramework(sourceText = '', filePath = '') {
    const ext = filePath.split('.').pop()?.toLowerCase();
    if (ext === 'cu' || ext === 'cuh' || sourceText.includes('__global__') || sourceText.includes('cudaMalloc')) {
      return GpuFrameworkType.CUDA;
    }
    if (ext === 'cl' || sourceText.includes('__kernel') || sourceText.includes('CLK_LOCAL_MEM_FENCE')) {
      return GpuFrameworkType.OPENCL;
    }
    if (ext === 'comp' || ext === 'spv' || sourceText.includes('gl_LocalInvocationID') || sourceText.includes('workgroupBarrier')) {
      return GpuFrameworkType.VULKAN_SPIRV;
    }
    if (ext === 'metal' || sourceText.includes('thread_position_in_threadgroup')) {
      return GpuFrameworkType.METAL;
    }
    return GpuFrameworkType.GENERIC_GPU;
  }

  auditGpu(ast, filePath = 'anonymous.cu', context = {}) {
    const sourceText = context.source || '';
    const framework = this.classifyFramework(sourceText, filePath);

    const boundsResult = this.boundsAuditor.auditGpuBoundsAst(ast, filePath, context);
    const subgroupResult = this.subgroupAuditor.auditSubgroupLeakAst(ast, filePath, context);

    const allFindings = [...boundsResult.findings, ...subgroupResult.findings];

    // Compute GPU Risk Score (GRS: 0-100)
    let rawScore =
      boundsResult.summary.sharedBoundsOverflows * 25 +
      boundsResult.summary.unsynchronizedSharedHazards * 20 +
      boundsResult.summary.bankConflictHazards * 15 +
      subgroupResult.summary.uninitializedRemnants * 25 +
      subgroupResult.summary.crossThreadLeaks * 20 +
      subgroupResult.summary.deviceBufferNonZeroized * 20;

    const grs = Math.min(100, rawScore);

    return {
      framework,
      findings: allFindings,
      summary: {
        framework,
        gpuRiskScore: grs,
        totalGpuViolations: allFindings.length,
        sharedBoundsOverflows: boundsResult.summary.sharedBoundsOverflows,
        unsynchronizedSharedHazards: boundsResult.summary.unsynchronizedSharedHazards,
        bankConflictHazards: boundsResult.summary.bankConflictHazards,
        uninitializedRemnants: subgroupResult.summary.uninitializedRemnants,
        crossThreadLeaks: subgroupResult.summary.crossThreadLeaks,
        deviceBufferNonZeroized: subgroupResult.summary.deviceBufferNonZeroized,
      },
    };
  }

  /**
   * Synthesize workgroup bounds-guarded shared memory access helper.
   */
  synthesizeGuardedSharedAccess(arrayName, indexVar, capacity) {
    return `// Hardware-Hardened Shared Memory Bounds Guard
if (${indexVar} < ${capacity}) {
    ${arrayName}[${indexVar}] = /* value */;
}`;
  }

  /**
   * Synthesize synchronized barrier statement.
   */
  synthesizeSynchronizedBarrier(framework = GpuFrameworkType.CUDA) {
    if (framework === GpuFrameworkType.OPENCL) {
      return `barrier(CLK_LOCAL_MEM_FENCE);`;
    }
    if (framework === GpuFrameworkType.VULKAN_SPIRV) {
      return `workgroupBarrier();`;
    }
    return `__syncthreads();`;
  }

  /**
   * Synthesize cooperative matrix / fragment zeroization helper.
   */
  synthesizeFragmentZeroization(fragmentName) {
    return `// Cooperative Matrix Hardware Remnant Scrubbing
nvcuda::wmma::fill_fragment(${fragmentName}, 0.0f);`;
  }

  /**
   * Synthesize GPU device memory zero-wipe before free.
   */
  synthesizeDeviceZeroize(bufferName, sizeBytes = 'sizeof(secret_key_t)') {
    return `// GPU High-Bandwidth VRAM Zero-Wipe Routine
cudaMemset(${bufferName}, 0, ${sizeBytes});
cudaDeviceSynchronize();
cudaFree(${bufferName});`;
  }
}
