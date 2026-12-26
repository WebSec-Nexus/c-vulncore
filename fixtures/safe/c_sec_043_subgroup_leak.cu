// Test Fixture: Safe against C-SEC-043 (Fragment Zeroization, Dynamic Activemask Shuffle, Wiped Device Memory)
// Demonstrates:
// 1. Cooperative matrix fragments zeroized via fill_fragment before computation
// 2. Safe warp shuffle with dynamic active lane mask (__activemask) and register scrubbing
// 3. Sensitive device memory zero-wiped with cudaMemset and synchronized before cudaFree

#include <cuda_runtime.h>
#include <mma.h>
#include <stdint.h>

__global__ void wmma_gemm_kernel_safe(float *d_out) {
    nvcuda::wmma::fragment<nvcuda::wmma::matrix_a, 16, 16, 16, half, nvcuda::wmma::row_major> fragA;
    nvcuda::wmma::fragment<nvcuda::wmma::matrix_b, 16, 16, 16, half, nvcuda::wmma::col_major> fragB;
    nvcuda::wmma::fragment<nvcuda::wmma::accumulator, 16, 16, 16, float> fragC;

    /* Safe: All cooperative matrix fragments zeroized prior to computation */
    nvcuda::wmma::fill_fragment(fragA, 0.0f);
    nvcuda::wmma::fill_fragment(fragB, 0.0f);
    nvcuda::wmma::fill_fragment(fragC, 0.0f);
    nvcuda::wmma::mma_sync(fragC, fragA, fragB, fragC);

    int val = 0x5A5A;
    /* Safe: Dynamic active thread ballot mask ensures inactive/divergent lanes are protected */
    unsigned int mask = __activemask();
    int safe_val = __shfl_down_sync(mask, val, 16);

    /* Safe: Register scrubbing */
    val = 0;
    d_out[threadIdx.x] = (float)safe_val;
}

void host_crypto_session_safe(void) {
    uint8_t *d_key = NULL;
    cudaMalloc((void**)&d_key, 32);

    /* Safe: Cryptographic device memory wiped with zeroization and synchronized before release */
    cudaMemset(d_key, 0, 32);
    cudaDeviceSynchronize();
    cudaFree(d_key);
}
