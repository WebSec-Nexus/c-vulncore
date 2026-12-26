// Test Fixture: Vulnerable to C-SEC-052 (Neural Kernel Formal Bound Invariant Violation & Unbounded Stride Hazard)
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>

// 1. Unbounded Loop Stride in Tensor Operator Kernel
void conv2d_forward_kernel(const float *in_data, size_t height, size_t width, size_t stride, float *out_data) {
    // Vulnerable: Variable stride lacking compile-time bounded assertion (e.g. assert(stride > 0 && stride <= MAX_STRIDE))
    for (size_t h = 0; h < height; h += stride) {
        for (size_t w = 0; w < width; w += stride) {
            out_data[h * width + w] = in_data[h * width + w] * 2.0f;
        }
    }
}

// 2. Unproven Multidimensional Flat Buffer Index Dereference
void tensor_multidim_strided_kernel(const float *in_data, size_t b, size_t c, size_t h, size_t w,
                                     size_t channels, size_t width, float *out_data) {
    // Vulnerable: Dereferencing flat buffer index without formal SMT-proven capacity check
    size_t flat_idx = (b * channels + c) * width + w;
    out_data[flat_idx] = in_data[flat_idx] + 1.0f;
}

// 3. Reduction Dimension Loop Invariant Omission
void tensor_gemm_reduction_kernel(const float *a, const float *b, float *c, size_t M, size_t N, size_t K) {
    // Vulnerable: Reduction loop lacks dimension assertions and integer overflow checks
    for (size_t i = 0; i < M; i++) {
        for (size_t j = 0; j < N; j++) {
            float sum = 0.0f;
            for (size_t k = 0; k < K; k++) {
                sum += a[i * K + k] * b[k * N + j];
            }
            c[i * N + j] = sum;
        }
    }
}
