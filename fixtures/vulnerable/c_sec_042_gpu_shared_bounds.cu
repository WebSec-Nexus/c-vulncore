// Test Fixture: Vulnerable to C-SEC-042 (GPU Shared Memory Workgroup Bounds Violation & Race Hazard)
// Demonstrates:
// 1. GPU_SHARED_BOUNDS_OVERFLOW: Shared memory buffer overflow when blockDim exceeds 64 elements
// 2. GPU_UNSYNCHRONIZED_SHARED_HAZARD: Missing __syncthreads barrier between write and cross-thread read
// 3. GPU_SHARED_BANK_CONFLICT_HAZARD: 32-stride shared memory access causing 32-way bank conflicts

#include <cuda_runtime.h>
#include <stdint.h>

__global__ void gpu_shared_stencil_vulnerable(float *output, const float *input) {
    __shared__ float s_cache[64];

    /* Vulnerable: threadIdx.x without bounds check for blockDim.x > 64 */
    s_cache[threadIdx.x] = input[threadIdx.x];

    /* Vulnerable: cross-thread neighbor read without __syncthreads() barrier */
    float neighbor = s_cache[threadIdx.x + 1];

    /* Vulnerable: 32-stride access pattern causing 32-way shared memory bank conflicts */
    float crypto_val = s_cache[threadIdx.x * 32];

    output[threadIdx.x] = s_cache[threadIdx.x] + neighbor + crypto_val;
}
