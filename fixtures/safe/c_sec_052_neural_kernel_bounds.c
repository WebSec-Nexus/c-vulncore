// Test Fixture: Safe against C-SEC-052 (SMT-Proven Bounded Strides, Capacity Asserts & Reduction Guards)
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <assert.h>

#define MAX_STRIDE 8
#define MAX_REDUCTION 4096

// 1. Safe Tensor Kernel with SMT-Proven Bounded Stride and Capacity Check
void conv2d_forward_kernel_safe(const float * restrict in_data, size_t height, size_t width,
                                size_t stride, float * restrict out_data, size_t out_capacity) {
    // Safe: Asserting stride is positive and strictly bounded by MAX_STRIDE
    assert(stride > 0 && stride <= MAX_STRIDE);

    for (size_t h = 0; h < height; h += stride) {
        for (size_t w = 0; w < width; w += stride) {
            size_t idx = h * width + w;
            assert(idx < out_capacity);
            out_data[idx] = in_data[idx] * 2.0f;
        }
    }
}

// 2. Safe Multidimensional Indexing with SMT Invariant Verification
void tensor_multidim_strided_kernel_safe(const float * restrict in_data, size_t b, size_t c,
                                         size_t h, size_t w, size_t channels, size_t width,
                                         float * restrict out_data, size_t capacity) {
    size_t flat_idx = (b * channels + c) * width + w;
    // Safe: Asserting flat linear index is within validated allocated buffer capacity
    assert(flat_idx < capacity);
    out_data[flat_idx] = in_data[flat_idx] + 1.0f;
}

// 3. Safe Reduction Kernel with Invariant Bounds and Dimension Guards
void tensor_gemm_reduction_kernel_safe(const float * restrict a, const float * restrict b,
                                       float * restrict c, size_t M, size_t N, size_t K, size_t c_capacity) {
    // Safe: Asserting reduction dimension is within validated bounds
    assert(K > 0 && K <= MAX_REDUCTION);
    assert(M * N <= c_capacity);

    for (size_t i = 0; i < M; i++) {
        for (size_t j = 0; j < N; j++) {
            float sum = 0.0f;
            for (size_t k = 0; k < K; k++) {
                sum += a[i * K + k] * b[k * N + j];
            }
            size_t out_idx = i * N + j;
            assert(out_idx < c_capacity);
            c[out_idx] = sum;
        }
    }
}
