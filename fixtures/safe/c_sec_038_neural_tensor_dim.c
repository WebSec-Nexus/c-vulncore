// Test Fixture: Safe against C-SEC-038 (Checked Dimensions, Verified Alignment & Masked Dequantization)
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>

// 1. Safe Tensor Allocation with __builtin_mul_overflow
void *onnx_allocate_tensor_buffer_safe(size_t batch, size_t channels, size_t height, size_t width) {
    size_t total_elements = 0;
    size_t total_bytes = 0;

    // Safe: Compiler built-in checked multiplication preventing wrap
    if (__builtin_mul_overflow(batch, channels, &total_elements) ||
        __builtin_mul_overflow(total_elements, height, &total_elements) ||
        __builtin_mul_overflow(total_elements, width, &total_elements) ||
        __builtin_mul_overflow(total_elements, sizeof(float), &total_bytes)) {
        return NULL; // TENSOR_ERR_DIM_OVERFLOW
    }

    return malloc(total_bytes);
}

// 2. Safe Quantization with Modulo Alignment & Checked Multiplication
void *ggml_allocate_quantized_weights_safe(size_t n_elements, size_t block_size) {
    if (block_size == 0 || (n_elements % block_size) != 0) {
        return NULL; // Alignment defect abort
    }

    size_t n_blocks = n_elements / block_size;
    size_t raw_bytes = 0;
    if (__builtin_mul_overflow(n_blocks, sizeof(uint32_t), &raw_bytes)) {
        return NULL; // Overflow abort
    }

    return malloc(raw_bytes);
}

// 3. Safe Dequantization with Bitmasking & Bound Assertion
static const float dequant_table[16] = {0.0f, 0.1f, 0.2f, 0.3f, 0.4f, 0.5f, 0.6f, 0.7f,
                                        0.8f, 0.9f, 1.0f, 1.1f, 1.2f, 1.3f, 1.4f, 1.5f};

float dequantize_weight_sample_safe(uint8_t quant_weight) {
    // Safe: Bitmask to 4-bit nibble ensuring index is strictly within [0, 15]
    uint8_t masked_index = quant_weight & 0x0F;
    return dequant_table[masked_index];
}
