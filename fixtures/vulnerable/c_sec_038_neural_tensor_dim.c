// Test Fixture: Vulnerable to C-SEC-038 (Neural Weight Tensor Dimension Integer Overflow)
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>

// 1. Unchecked Tensor Dimension Multiplication in Allocation
void *onnx_allocate_tensor_buffer(size_t batch, size_t channels, size_t height, size_t width) {
    // Vulnerable: Multiplying 4 dimensions without overflow check
    size_t total_bytes = batch * channels * height * width * sizeof(float);
    void *buf = malloc(total_bytes);
    return buf;
}

// 2. Quantization Block Stride Calculation without Alignment and Overflow Check
void *ggml_allocate_quantized_weights(size_t n_elements, size_t block_size) {
    // Vulnerable: Block calculation lacks alignment check and overflow protection
    size_t n_blocks = n_elements / block_size;
    size_t raw_bytes = n_blocks * sizeof(uint32_t);
    return malloc(raw_bytes);
}

// 3. Adversarial Dequantization Table Lookup without Bitmasking or Bounds Check
static const float dequant_table[16] = {0.0f, 0.1f, 0.2f, 0.3f, 0.4f, 0.5f, 0.6f, 0.7f,
                                        0.8f, 0.9f, 1.0f, 1.1f, 1.2f, 1.3f, 1.4f, 1.5f};

float dequantize_weight_sample(uint8_t quant_weight) {
    // Vulnerable: Unmasked codebook lookup susceptible to out-of-bounds heap reading
    float weight = dequant_table[quant_weight];
    return weight;
}
