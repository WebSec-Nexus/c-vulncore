// Test Fixture: Vulnerable to C-SEC-053 (Tensor Execution Non-Interference Failure & Workspace Aliasing Defect)
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>

// 1. Shared Static Mutable Workspace without Thread-Local or Arena Scoping
static float scratchpad[1024];

// 2. Unrestricted Pointer Aliasing between Input, Weight, and Output Tensors
void tensor_operator_kernel(float *in, float *weights, float *out, size_t len) {
    // Vulnerable: Non-restrict pointers and missing runtime disjointness check allow aliasing corruption
    for (size_t i = 0; i < len; i++) {
        scratchpad[i] = in[i] * weights[i];
        out[i] = scratchpad[i] + 0.5f;
    }
}

// 3. Sensitive Model Weight-Dependent Branching Timing Side-Channel
void tensor_sensitive_activation_kernel(float *in, const float *secret_weights, float *out, size_t len) {
    for (size_t i = 0; i < len; i++) {
        // Vulnerable: Branching directly on secret model weight creates timing side-channel
        if (secret_weights[i] > 0.0f) {
            out[i] = in[i] * 1.5f;
        } else {
            out[i] = in[i] * 0.5f;
        }
    }
}
