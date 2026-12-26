// Test Fixture: Vulnerable to C-SEC-043 (Subgroup Data Remnant, Unchecked Mask Shuffle, Device Buffer Leak)
// Demonstrates:
// 1. SUBGROUP_UNINITIALIZED_REMNANT: Uninitialized cooperative matrix fragment consumed in arithmetic
// 2. SUBGROUP_CROSS_THREAD_LEAK: Warp shuffle primitive with unconditional full mask across divergent lanes
// 3. GPU_DEVICE_BUFFER_NON_ZEROIZED: Sensitive GPU device allocation freed without memory zeroization

#include <cuda_runtime.h>
#include <mma.h>
#include <stdint.h>

__global__ void wmma_gemm_kernel_vulnerable(float *d_out) {
    nvcuda::wmma::fragment<nvcuda::wmma::matrix_a, 16, 16, 16, half, nvcuda::wmma::row_major> fragA;
    nvcuda::wmma::fragment<nvcuda::wmma::matrix_b, 16, 16, 16, half, nvcuda::wmma::col_major> fragB;
    nvcuda::wmma::fragment<nvcuda::wmma::accumulator, 16, 16, 16, float> fragC;

    /* Vulnerable: Cooperative matrix fragment consumed without fill_fragment zeroization */
    nvcuda::wmma::mma_sync(fragC, fragA, fragB, fragC);

    /* Vulnerable: Secret shuffle across warp with unconditional mask risking divergent leak */
    int secret_key_val = 0x5A5A;
    int leaked = __shfl_down_sync(0xFFFFFFFF, secret_key_val, 16);

    d_out[threadIdx.x] = (float)leaked;
}

void host_crypto_session_vulnerable(void) {
    uint8_t *d_key = NULL;
    cudaMalloc((void**)&d_key, 32);

    /* Vulnerable: Sensitive cryptographic buffer freed without prior cudaMemset zeroization */
    cudaFree(d_key);
}
