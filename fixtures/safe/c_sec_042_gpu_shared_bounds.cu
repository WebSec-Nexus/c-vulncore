// Test Fixture: Safe against C-SEC-042 (Guarded Shared Memory, Barrier Sync, Padded Bank Conflict Mitigation)
// Demonstrates:
// 1. Guarded shared memory access ensuring blockDim bounds compliance
// 2. Barrier synchronization (__syncthreads) between writes and cross-thread reads
// 3. Conflict-free padded layout (33 columns) preventing warp bank serialization

#include <cuda_runtime.h>
#include <stdint.h>

__global__ void gpu_shared_stencil_safe(float *output, const float *input) {
    __shared__ float s_padded[32][33];
    __shared__ float s_cache[64];

    /* Safe: Workgroup bounds check prevents out-of-bounds access when blockDim > 64 */
    if (threadIdx.x < 64) {
        s_cache[threadIdx.x] = input[threadIdx.x];
    }

    /* Safe: Explicit barrier synchronization ensures writes are visible before reads */
    __syncthreads();

    float neighbor = 0.0f;
    /* Safe: Guarded read prevents out-of-bounds cross-thread reading */
    if (threadIdx.x < 63) {
        neighbor = s_cache[threadIdx.x + 1];
    }

    /* Safe: Padded 33-column allocation and stride-1 indexing eliminates bank conflicts */
    if (threadIdx.x < 32) {
        s_padded[threadIdx.x][0] = neighbor;
    }

    output[threadIdx.x] = neighbor;
}
